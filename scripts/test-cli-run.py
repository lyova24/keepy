#!/usr/bin/env python3
"""Exercise the local run password prompt with a real terminal and piped stdout."""

import json
import os
import pathlib
import pty
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time


PASSWORD = b'synthetic-run-password'
SECRET = b'synthetic run value'


def run_with_terminal(binary, environment, config, keys, status, stdout, diagnostic, interrupt=False):
    master, terminal = pty.openpty()
    try:
        attributes = termios.tcgetattr(terminal)
        child = subprocess.Popen(
            [binary, 'run', '--config', config, '--', '/usr/bin/printenv', 'KEEPY_RUN_PTY'],
            stdin=terminal, stdout=subprocess.PIPE, stderr=terminal, env=environment,
        )
        try:
            transcript = bytearray()
            deadline = time.monotonic() + 10
            while b'Keepy master password' not in transcript:
                assert time.monotonic() < deadline, 'Keepy run password prompt did not open'
                if select.select([master], [], [], 0.1)[0]:
                    transcript.extend(os.read(master, 4096))
            assert not termios.tcgetattr(terminal)[3] & termios.ECHO
            os.write(master, keys)
            if interrupt:
                # Enter restores the TTY before the broker finishes password verification.
                while termios.tcgetattr(terminal) != attributes:
                    assert time.monotonic() < deadline, 'Keepy run did not restore the terminal'
                    time.sleep(0.001)
                assert child.poll() is None
                child.send_signal(signal.SIGTERM)
            output, _ = child.communicate(timeout=10)
            while select.select([master], [], [], 0)[0]:
                transcript.extend(os.read(master, 4096))
            assert child.returncode == status
            assert output == stdout
            assert diagnostic in transcript
            assert PASSWORD not in transcript and SECRET not in transcript
            assert termios.tcgetattr(terminal) == attributes
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
    finally:
        os.close(master)
        os.close(terminal)


def main():
    binary = pathlib.Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix='keepy-run-pty-') as directory:
        environment = {**os.environ, 'KEEPY_DATA_DIR': directory}
        core = subprocess.Popen([binary.with_name('keepy-core')], env=environment,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            def request(command, **params):
                core.stdin.write(json.dumps({'id': 1, 'command': command, **params}) + '\n')
                core.stdin.flush()
                return json.loads(core.stdout.readline())['result']

            vault = request('create_vault', name='Run fixture', password=PASSWORD.decode())
            entry = request('add_entry', name='Run entry', fields=[{
                'label': 'Run field', 'kind': 'secret', 'value': SECRET.decode(), 'masked': True,
            }])['nodes'][0]
            config = pathlib.Path(directory) / 'keepy.json'
            config.write_text(json.dumps({'vault_id': vault['id'], 'env': [{
                'name': 'KEEPY_RUN_PTY', 'entry_id': entry['id'], 'field_id': entry['fields'][0]['id'],
            }]}))
            run_with_terminal(binary, environment, config, PASSWORD + b'\r', 0, SECRET + b'\n', b'')
            run_with_terminal(binary, environment, config, b'incorrect\r', 3, b'', b'run_unlock_failed:')
            run_with_terminal(binary, environment, config, PASSWORD + b'\x1b', 130, b'', b'run_cancelled:')
            run_with_terminal(binary, environment, config, PASSWORD + b'\x03', 130, b'', b'run_cancelled:')
            run_with_terminal(binary, environment, config, PASSWORD + b'\r', 130, b'', b'run_cancelled:', interrupt=True)
        finally:
            core.stdin.close()
            core.wait(timeout=8)
    print('Keepy run PTY acceptance passed for hidden input, failed unlock and cancellation.')


if __name__ == '__main__':
    main()
