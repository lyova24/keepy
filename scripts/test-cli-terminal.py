#!/usr/bin/env python3
"""Exercise the real CLI under a PTY; optionally render its ANSI screen for QA."""
import argparse
import concurrent.futures
import fcntl
import json
import os
import pathlib
import pty
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import termios
import time


def screen(data, width=90, height=26):
    cells = [[' '] * width for _ in range(height)]
    x = y = 0
    tokens = re.split(r'(\x1b\[[0-9;?]*[A-Za-z])', data.decode('utf-8', 'replace'))
    for token in tokens:
        if token.startswith('\x1b['):
            args, op = token[2:-1], token[-1]
            if op == 'J' and args == '2':
                cells = [[' '] * width for _ in range(height)]
            if op in ['H', 'f']:
                values = [int(v or '1') for v in args.split(';')]
                y, x = values[0] - 1, (values[1] if len(values) > 1 else 1) - 1
            continue
        for char in token:
            if char == '\r':
                x = 0
            elif char == '\n':
                y += 1
            elif char >= ' ':
                if 0 <= y < height and 0 <= x < width:
                    cells[y][x] = char
                x += 1
    return [''.join(row).rstrip() for row in cells]


def render(data, path, width=90):
    from PIL import Image, ImageDraw, ImageFont
    lines = screen(data, width=width)
    image = Image.new('RGB', (width * 11 + 30, 610), '#111821')
    draw = ImageDraw.Draw(image)
    font = ImageFont.truetype('/System/Library/Fonts/Menlo.ttc', 17)
    for i, line in enumerate(lines):
        color = '#e4edf5'
        draw.text((18, 14 + i * 22), line, font=font, fill=color)
    image.save(path)


def close_ssh_connection(listener):
    try:
        connection, _ = listener.accept()
    except TimeoutError as error:
        raise AssertionError('OpenSSH never connected to the local SSH listener') from error
    with connection:
        connection.settimeout(5)
        with connection.makefile('rb') as client:
            try:
                banner = client.readline(256)
            except TimeoutError as error:
                raise AssertionError('Local SSH connection opened without a client banner') from error
            assert banner.startswith(b'SSH-2.0-'), 'Expected the real SSH client banner'
        connection.shutdown(socket.SHUT_WR)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=pathlib.Path)
    parser.add_argument('--render-dir', type=pathlib.Path)
    parser.add_argument('--clipboard-unavailable', action='store_true',
                        help='check the macOS copy fallback with the pasteboard helper absent')
    args = parser.parse_args()
    if args.render_dir:
        args.render_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='keepy-terminal-') as directory:
        board = 'keepy-pty-' + pathlib.Path(directory).name
        environment = {**os.environ, 'KEEPY_DATA_DIR': directory, 'KEEPY_PASTEBOARD': board}
        binary = args.binary.resolve()
        cases = [(90, None), (48, None), (90, signal.SIGTERM)]
        if args.clipboard_unavailable:
            without_helper = pathlib.Path(directory) / 'without-pasteboard-helper'
            without_helper.mkdir()
            shutil.copy2(binary.with_name('keepy-core'), without_helper)
            binary = pathlib.Path(shutil.copy2(binary, without_helper))
            cases = [(48, None)]
        core = subprocess.Popen([str(binary.with_name('keepy-core'))],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=environment, text=True)
        def core_request(command, **params):
            core.stdin.write(json.dumps({'id': 1, 'command': command, **params}) + '\n')
            core.stdin.flush()
            response = json.loads(core.stdout.readline())
            assert 'error' not in response, response
            return response['result']
        core_request('create_vault', name='Tree Demo', password='password123')
        group = core_request('add_group', name='Development')['nodes'][0]['id']
        key_path = pathlib.Path(directory) / 'test-key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key_path)], check=True)
        key = core_request('add_ssh_key', name='Synthetic SSH key', private_key=key_path.read_text())['ssh_keys'][0]['id']
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(12)
        port = listener.getsockname()[1]
        core_request('add_entry', parent_id=group, name='Server', fields=[
            {'label': 'Username', 'kind': 'text', 'masked': False, 'value': 'synthetic-user'},
            {'label': 'Password', 'kind': 'secret', 'masked': True, 'value': 'synthetic-secret'},
            {'label': 'Connection test', 'kind': 'ssh', 'masked': False, 'value': '', 'ssh': {'user': 'synthetic', 'address': '127.0.0.1', 'port': port, 'key_id': key}}])
        try:
            for columns, exit_signal in cases:
                master, slave = pty.openpty()
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 26, columns, 0, 0))
                before = termios.tcgetattr(slave)
                process = subprocess.Popen([str(binary), 'tui'], stdin=slave,
                                           stdout=slave, stderr=slave, env=environment)
                data = bytearray()
                def until(text):
                    deadline = time.monotonic() + 12
                    while text not in data:
                        assert time.monotonic() < deadline, (
                            f'Timed out waiting for {text!r}\n' + '\n'.join(screen(data, width=columns))
                        )
                        if select.select([master], [], [], .1)[0]:
                            data.extend(os.read(master, 65536))
                    while select.select([master], [], [], .05)[0]:
                        data.extend(os.read(master, 65536))
                def step(keys, expected):
                    data.clear()
                    os.write(master, keys)
                    until(expected)
                def shot(name):
                    if args.render_dir:
                        render(data, args.render_dir / f'{columns}-{name}.png', width=columns)
                try:
                    until(b'Unlock vault')
                    assert b'Save' not in data
                    assert not termios.tcgetattr(slave)[3] & termios.ECHO
                    step(b'password123', b'***********')
                    assert b'password123' not in data
                    shot('unlock-masked')
                    if exit_signal:
                        process.send_signal(exit_signal)
                    else:
                        # A single Enter must authenticate and open the actual tree.
                        step(b'\r', b'Development')
                        assert b'"session"' not in data and b'"unlocked"' not in data
                        step(b'\x1b[B\r', b'Server')
                        step(b'\x1b[B\r', b'Username')
                        step(b'\x1b[B', b'Enter copy')
                    if args.clipboard_unavailable:
                        step(b'\x1b[B', b'Enter copy')
                        step(b'\r', b'Reveal for manual copying')
                        assert b'Clipboard unavailable' in data
                        assert b'Copied to clipboard' not in data and b'synthetic-secret' not in data
                        shot('clipboard-unavailable')
                        step(b'\r', b'Password [masked]')
                        assert b'synthetic-secret' not in data
                        step(b'\r', b'Reveal for manual copying')
                        step(b'\x1b[B\r', b'synthetic-secret')
                        shot('clipboard-fallback')
                        step(b'\x1b', b'Password [masked]')
                        assert b'synthetic-secret' not in data
                    elif not exit_signal:
                        shot('text-selected')
                        step(b'\r', b'Copied to clipboard')
                        reader = args.binary.resolve().with_name('keepy-test-pasteboard-read')
                        if reader.exists():
                            value = subprocess.check_output([str(reader), board], text=True)
                            assert value == 'synthetic-user'
                        assert b'synthetic-user' not in data
                        shot('copied')
                        step(b'\x1b[B\r', b'Copied to clipboard')
                        if reader.exists():
                            value = subprocess.check_output([str(reader), board], text=True)
                            assert value == 'synthetic-secret'
                        assert b'synthetic-secret' not in data
                        step(b' ', b'Reveal for manual copying')
                        shot('field-actions')
                        step(b'\x1b[B\r', b'synthetic-secret')
                        shot('manual-copy')
                        step(b'\x1b', b'Password [masked]')
                        assert b'synthetic-secret' not in data
                        step(b'?', b'Keyboard help')
                        shot('help')
                        step(b'\x1b', b'Password [masked]')
                        # Wait for the selected SSH row to redraw before handing input to OpenSSH.
                        step(b'\x1b[B', b'Enter connect SSH')
                        assert any(line.startswith('>') and line.endswith('Connection test')
                                   for line in screen(data, width=columns))
                        # Finish the real client's loopback connection without relying on port refusal.
                        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as endpoint:
                            accepted = endpoint.submit(close_ssh_connection, listener)
                            data.clear()
                            os.write(master, b'\r')
                            accepted.result(timeout=18)
                        until(b'Connection closed by 127.0.0.1')
                        until(b'SSH exited with an error')
                        assert not termios.tcgetattr(slave)[3] & termios.ECHO, 'TUI did not resume after SSH'
                        shot('ssh-returned')
                        # Create and rename through the actual navigation and forms.
                        step(b'g', b'Choose destination folder')
                        step(b'\r', b'New folder')
                        step(b'PTY folder\r', b'PTY folder')
                        step(b'r', b'Rename folder')
                        step(b'\x15Renamed folder\r', b'Renamed folder')
                        current = core_request('bootstrap')['current']
                        assert 'Renamed folder' in json.dumps(current)
                    if not exit_signal:
                        step(b'\x1b', b'Unlock / select vault')
                        os.write(master, b'\x03')
                    process.wait(timeout=8)
                    assert process.returncode == 0
                    assert termios.tcgetattr(slave) == before, 'Terminal state was not restored'
                    print(f'PTY acceptance passed at {columns} columns (signal={exit_signal}).')
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
                    os.close(master)
                    os.close(slave)
        finally:
            listener.close()
            core.stdin.close()
            core.wait(timeout=8)


if __name__ == '__main__':
    main()
