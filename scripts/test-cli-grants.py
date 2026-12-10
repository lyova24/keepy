#!/usr/bin/env python3
"""Exercise reusable grant creation and revocation through real human terminals."""
import argparse
import fcntl
import importlib.util
import json
import os
import pathlib
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('terminal_qa', pathlib.Path(__file__).with_name('test-cli-terminal.py'))
qa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qa)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=pathlib.Path)
    parser.add_argument('--render-dir', type=pathlib.Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    if args.render_dir:
        args.render_dir.mkdir(parents=True, exist_ok=True)
    for columns in [90, 48]:
        with tempfile.TemporaryDirectory(prefix='keepy-grants-') as directory:
            env = {**os.environ, 'KEEPY_DATA_DIR': directory}
            core = subprocess.Popen([str(binary.with_name('keepy-core'))], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)
            def core_request(command, **params):
                core.stdin.write(json.dumps({'id': 1, 'command': command, **params}) + '\n')
                core.stdin.flush()
                response = json.loads(core.stdout.readline())
                assert 'error' not in response, response
                return response['result']
            core_request('create_vault', name='Reusable Demo', password='password123')
            fixture = core_request('add_entry', name='Build server', fields=[{'label': 'API token', 'kind': 'secret', 'masked': True, 'value': 'synthetic-retained-value'}])
            entry = fixture['nodes'][0]['id']
            field = fixture['nodes'][0]['fields'][0]['id']
            core_request('lock_vault')
            agent = None
            try:
                for revoke in [False, True]:
                    master, slave = pty.openpty()
                    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 26, columns, 0, 0))
                    before = termios.tcgetattr(slave)
                    human = subprocess.Popen([str(binary), 'grant'], stdin=slave, stdout=slave, stderr=slave, env=env)
                    data = bytearray()
                    def until(text):
                        deadline = time.monotonic() + 12
                        while text not in data:
                            assert time.monotonic() < deadline, '\n'.join(qa.screen(data, width=columns))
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
                            qa.render(data, args.render_dir / f'{columns}-{name}.png', width=columns)
                    try:
                        until(b'Master password')
                        step(b'password123\r', b'Reusable agent grants')
                        if not revoke:
                            step(b'\r', b'Choose permission')
                            step(b'\x1b[B\r', b'Select fields for agent read')
                            step(b' ', b'[x]')
                            shot('selected-fields')
                            step(b'\r', b'Reusable grant details')
                            step(b'\r\r', b'Create reusable grant')
                            assert not list(pathlib.Path(directory).glob('grants/*.json'))
                            shot('review')
                            step(b'\x1b[F\r', b'Reusable grant created')
                            shot('created')
                            files = list(pathlib.Path(directory).glob('grants/*.json'))
                            assert len(files) == 1
                            grant_file = str(files[0])
                            step(b'\x1b', b'Reusable agent grants')
                        else:
                            step(b'\x1b[B\r', b'Select a reusable grant')
                            step(b'\r', b'Revoke reusable grant')
                            shot('revoke-review')
                            step(b'\x1b[F\r', b'Access revoked')
                            step(b'\x1b', b'Reusable agent grants')
                        assert b'synthetic-retained-value' not in data and b'password123' not in data
                        os.write(master, b'\x1b')
                        human.wait(timeout=8)
                        assert human.returncode == 0 and termios.tcgetattr(slave) == before
                    finally:
                        if human.poll() is None:
                            human.kill()
                        human.wait()
                        os.close(master)
                        os.close(slave)
                    if not revoke:
                        agent = subprocess.Popen([str(binary), 'session'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)
                        auth = {}
                        def request(command, **params):
                            agent.stdin.write(json.dumps({'version': 1, 'id': 1, 'command': command, 'params': params, **auth}) + '\n')
                            agent.stdin.flush()
                            assert select.select([agent.stdout], [], [], 8)[0]
                            return json.loads(agent.stdout.readline())
                        receipt = request('access_claim', grant_file=grant_file)
                        assert receipt['ok'], receipt
                        auth.update(vault_id=receipt['result']['vault_id'], session=receipt['result']['session'])
                        assert request('field_value', entry_id=entry, id=field)['result']['value'] == 'synthetic-retained-value'
                    else:
                        assert request('field_value', entry_id=entry, id=field)['ok'] is False
                print(f'Reusable CLI grant acceptance passed at {columns} columns.')
            finally:
                if agent:
                    agent.kill()
                    agent.wait()
                core.stdin.close()
                core.wait(timeout=8)


if __name__ == '__main__':
    main()
