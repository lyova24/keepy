#!/usr/bin/env python3
"""Exercise the Linux CLI over a disposable loopback OpenSSH connection."""

import argparse
import fcntl
import json
import os
import pathlib
import pty
import pwd
import select
import shlex
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import termios
import time
from contextlib import contextmanager


PASSWORD = 'fixture-password'
SECRET = 'fixture-private-value'
URL = 'https://example.test/fixture-private-url'
DOWN = b'\x1b[B'
ENTER = b'\r'
ESC = b'\x1b'


def keygen(path):
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(path)],
                   check=True, timeout=10)


@contextmanager
def ssh_server(root):
    host_key, login_key = root / 'host-key', root / 'login-key'
    keygen(host_key)
    keygen(login_key)
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
    user = pwd.getpwuid(os.getuid()).pw_name
    config = root / 'sshd.conf'
    config.write_text(f'''Port {port}
ListenAddress 127.0.0.1
HostKey {host_key}
PidFile {root / 'sshd.pid'}
AuthorizedKeysFile {login_key.with_suffix('.pub')}
AllowUsers {user}
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
DisableForwarding yes
''')
    known_hosts = root / 'known-hosts'
    known_hosts.write_text(f"[127.0.0.1]:{port} " + host_key.with_suffix('.pub').read_text())
    with (root / 'sshd.log').open('w+') as log:
        server = subprocess.Popen(['/usr/sbin/sshd', '-D', '-e', '-f', str(config)],
                                  stdout=log, stderr=log, start_new_session=True)
        try:
            deadline = time.monotonic() + 8
            while True:
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=.2):
                        break
                except OSError:
                    if server.poll() is not None or time.monotonic() >= deadline:
                        log.seek(0)
                        raise AssertionError(f'Loopback sshd failed to start: {log.read()}') from None
                    time.sleep(.05)
            yield ['ssh', '-F', '/dev/null', '-i', str(login_key), '-p', str(port),
                   '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
                   '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={known_hosts}',
                   '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=5',
                   f'{user}@127.0.0.1'], user, port
        finally:
            if server.poll() is None:
                os.killpg(server.pid, signal.SIGTERM)
                server.wait(timeout=8)


class Session:
    def __init__(self, command, **options):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        text=True, **options)
        self.auth = {}

    def request(self, command, **params):
        request = {'version': 1, 'id': 1, 'command': command, 'params': params, **self.auth}
        self.process.stdin.write(json.dumps(request) + '\n')
        self.process.stdin.flush()
        assert select.select([self.process.stdout], [], [], 12)[0], f'No response: {command}'
        reply = json.loads(self.process.stdout.readline())
        assert reply['id'] == 1, f'Mismatched response: {command}'
        return reply

    def run(self, command, **params):
        reply = self.request(command, **params)
        assert reply['ok'], f"{command} failed ({reply.get('error', {}).get('code')})"
        return reply['result']

    def authorize(self, receipt):
        self.auth = {key: receipt[key] for key in ('vault_id', 'session')}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process.stdout.close()


class Terminal:
    def __init__(self, command):
        self.master, self.slave = pty.openpty()
        self.resize(90)
        self.saved = termios.tcgetattr(self.slave)
        self.process = subprocess.Popen(command, stdin=self.slave, stdout=self.slave,
                                        stderr=self.slave, env={**os.environ, 'TERM': 'xterm-256color'})
        self.data = bytearray()

    def resize(self, columns):
        self.columns = columns
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, columns, 0, 0))
        if hasattr(self, 'process'):
            self.process.send_signal(signal.SIGWINCH)

    def until(self, text):
        deadline = time.monotonic() + 12
        while text not in self.data:
            ready = select.select([self.master], [], [], max(0, deadline - time.monotonic()))[0]
            assert ready, f'Missing terminal output: {text!r}'
            self.data.extend(os.read(self.master, 65536))
            assert time.monotonic() < deadline, f'Missing terminal output: {text!r}'

    def step(self, keys, expected):
        self.data.clear()
        os.write(self.master, keys)
        self.until(expected)

    def exit(self):
        self.step(b'\x03', f'KEEPY_REMOTE_TTY_RESTORED 24 {self.columns}'.encode())
        assert self.process.wait(timeout=8) == 0
        assert termios.tcgetattr(self.slave) == self.saved

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        os.close(self.master)
        os.close(self.slave)


def terminal_command(ssh, command):
    # Check the server-side PTY before OpenSSH tears it down. The local PTY
    # restoration is verified separately after the ssh client exits.
    remote = (f'before=$(stty -g); {command}; status=$?; '
              'test "$before" = "$(stty -g)" || exit 98; '
              'printf "KEEPY_REMOTE_TTY_RESTORED %s\\n" "$(stty size)"; exit "$status"')
    return [*ssh[:1], '-tt', *ssh[1:], remote]


def remote_cli(binary, vault_dir):
    # A configured no-op browser would falsely report success if dispatched.
    return shlex.join(['env', '-i', 'PATH=/usr/bin:/bin', 'TERM=xterm-256color',
                       f'HOME={pwd.getpwuid(os.getuid()).pw_dir}', f'KEEPY_DATA_DIR={vault_dir}',
                       'BROWSER=/bin/true', str(binary)])


def exercise_tui(ssh, remote):
    with Terminal(terminal_command(ssh, remote + ' tui')) as human:
        human.until(b'Unlock vault')
        human.step(PASSWORD.encode(), b'********')
        assert PASSWORD.encode() not in human.data
        human.step(ENTER, b'SSH fixture entry')
        human.step(DOWN + ENTER, b'Headless secret')
        human.step(DOWN, b'Enter copy')
        human.step(ENTER, b'Reveal for manual copying')
        assert SECRET.encode() not in human.data
        human.step(DOWN + ENTER, SECRET.encode())
        human.step(ESC, b'Headless secret [masked]')
        assert SECRET.encode() not in human.data
        human.step(DOWN, b'Enter open')
        human.step(ENTER, b'No graphical browser')
        assert b'Opened in browser' not in human.data and URL.encode() not in human.data
        human.step(ESC, b'Headless URL')
        human.step(DOWN, b'Enter connect SSH')
        human.step(ENTER, b'Are you sure you want to continue connecting')
        human.step(b'no\r', b'SSH exited with an error')
        human.resize(48)
        human.step(b'?', b'Keyboard help')
        human.step(ESC, b'Nested SSH')
        human.step(ESC, b'Unlock / select vault')
        human.exit()


def exercise_approval(ssh, remote, vault, entry, fields, private_key):
    with Session([*ssh, remote + ' session']) as agent:
        secret, url, ssh_field = fields
        request = agent.run('access_request', vault_id=vault, lifetime_seconds=60,
                            scope={'operation': 'read', 'resources': [secret, ssh_field]},
                            label='SSH fixture agent')
        assert request['state'] == 'pending' and request['approval_channel'] == 'cli'
        rid = request['request_id']
        # Exec the approver as the remote SSH session process. The restoration
        # wrapper used for graceful TUI exit would leave a shell supervising it.
        with Terminal([*ssh[:1], '-tt', *ssh[1:], 'exec ' + remote + ' approve']) as human:
            human.until(b'SSH fixture agent')
            human.step(ENTER, b'Unlock to approve')
            human.step(b'\x1b[F\x1b[A\r', b'Master password')
            human.step(PASSWORD.encode(), b'********')
            assert PASSWORD.encode() not in human.data
            human.step(ENTER, b'Review agent access')
            assert agent.run('access_status', request_id=rid)['state'] == 'pending'
            human.step(b'\x1b[F\x1b[A\r', b'Approved')
            receipt = agent.run('access_status', request_id=rid)
            agent.authorize(receipt)
            assert agent.run('field_value', entry_id=entry, id=secret)['value'] == SECRET
            credential = agent.run('ssh_credential', entry_id=entry, id=ssh_field)
            assert credential['key']['private_key'] == private_key.strip()
            assert not agent.request('field_value', entry_id=entry, id=url)['ok']
            assert b'BEGIN OPENSSH PRIVATE KEY' not in human.data and SECRET.encode() not in human.data
            human.process.terminate()  # actual SSH transport disconnect
            human.process.wait(timeout=8)
            assert termios.tcgetattr(human.slave) == human.saved
        agent.auth.clear()
        deadline = time.monotonic() + 5
        while agent.run('access_status', request_id=rid)['state'] != 'expired':
            assert time.monotonic() < deadline, 'Approval survived SSH disconnect'
            time.sleep(.05)
        agent.authorize(receipt)
        assert not agent.request('ssh_credential', entry_id=entry, id=ssh_field)['ok']


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog='Run as an unprivileged disposable Linux user with default OpenSSH client settings.')
    parser.add_argument('binary', type=pathlib.Path)
    binary = parser.parse_args().binary.resolve()
    with tempfile.TemporaryDirectory(prefix='keepy-ssh-') as scratch:
        root = pathlib.Path(scratch)
        vault_dir = root / 'vault-data'
        with ssh_server(root) as (ssh, user, port):
            nested_key = root / 'nested-key'
            keygen(nested_key)
            private_key = nested_key.read_text()
            nested_key.unlink()
            shared_tmp = root / 'shared tmp'
            shared_tmp.mkdir()
            shared_tmp.chmod(0o777)
            # Start a shared broker before either headless SSH client connects.
            environment = {**os.environ, 'KEEPY_DATA_DIR': str(vault_dir),
                           'DISPLAY': ':987', 'BROWSER': '/bin/true', 'TMPDIR': str(shared_tmp)}
            with Session([str(binary), 'session'], env=environment) as setup:
                receipt = setup.run('vault_create', name='Remote vault', password=PASSWORD,
                                    confirmation=PASSWORD)
                setup.authorize(receipt)
                key = setup.run('ssh_key_add', name='Nested SSH key', private_key=private_key)['id']
                entry = setup.run('entry_create', name='SSH fixture entry', fields=[
                    {'label': 'Headless secret', 'kind': 'secret', 'masked': True, 'value': SECRET},
                    {'label': 'Headless URL', 'kind': 'url', 'masked': True, 'value': URL},
                    {'label': 'Nested SSH', 'kind': 'ssh', 'masked': False, 'value': '',
                     'ssh': {'user': user, 'address': '127.0.0.1', 'port': port, 'key_id': key}},
                ])['id']
                tree = setup.run('tree')
                fields = [row['id'] for row in tree['items'] if row['type'] == 'field']
                assert SECRET not in json.dumps(tree) and URL not in json.dumps(tree)
                lease = setup.run('ssh_connect', entry_id=entry, id=fields[2], io='external')
                agent_path = pathlib.Path(next(arg.split('=', 1)[1] for arg in lease['args']
                                              if arg.startswith('IdentityAgent=')))
                assert agent_path.parent.parent == pathlib.Path('/tmp')
                assert stat.S_IMODE(agent_path.parent.stat().st_mode) == 0o700
                setup.run('ssh_finish', lease_id=lease['lease_id'])
                assert not agent_path.parent.exists()
                remote = remote_cli(binary, vault_dir)
                with Session([*ssh, remote + ' session']) as client:
                    client.authorize(client.run('vault_unlock', vault_id=receipt['vault_id'], password=PASSWORD))
                    copy = client.request('field_copy', entry_id=entry, id=fields[0])
                    browser = client.request('url_open', entry_id=entry, id=fields[1], confirm=True)
                    assert not copy['ok'] and copy['error']['code'] == 'clipboard_unavailable'
                    assert not browser['ok'] and browser['error']['code'] == 'browser_unavailable'
                    assert SECRET not in json.dumps(copy) and URL not in json.dumps(browser)
                exercise_tui(ssh, remote)
                exercise_approval(ssh, remote, receipt['vault_id'], entry, fields, private_key)
    print('Headless Linux SSH acceptance passed: TUI, nested host-key prompt, approval, and disconnect.')


if __name__ == '__main__':
    main()
