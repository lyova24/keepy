#!/usr/bin/env python3
"""Human terminal approval and an independent agent pipe, using synthetic data only."""
import argparse
import fcntl
import json
import os
import pathlib
import pty
import select
import struct
import subprocess
import tempfile
import termios
import time
import importlib.util
import sys

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('terminal_qa', pathlib.Path(__file__).with_name('test-cli-terminal.py'))
qa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qa)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=pathlib.Path)
    parser.add_argument('--render-dir', type=pathlib.Path)
    parser.add_argument('--check-expiry', action='store_true', help='Wait for a pending request to expire at 90 columns.')
    args = parser.parse_args()
    binary = args.binary.resolve()
    if args.render_dir:
        args.render_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='keepy-approval-') as directory:
        env = {**os.environ, 'KEEPY_DATA_DIR': directory}
        core = subprocess.Popen([str(binary.with_name('keepy-core'))], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)
        def core_request(command, **params):
            core.stdin.write(json.dumps({'id': 1, 'command': command, **params}) + '\n')
            core.stdin.flush()
            response = json.loads(core.stdout.readline())
            assert 'error' not in response, response
            return response['result']
        vault = core_request('create_vault', name='Approval Demo', password='password123')['id']
        data = core_request('add_entry', name='Build server', fields=[
            {'label': 'API token', 'kind': 'secret', 'masked': True, 'value': 'synthetic-approved-value'},
            {'label': 'Other password', 'kind': 'secret', 'masked': True, 'value': 'synthetic-unrelated-value'}])
        entry = data['nodes'][0]['id']
        field, other = [f['id'] for f in data['nodes'][0]['fields']]
        core_request('lock_vault')
        try:
            for columns in [90, 48]:
                agent = subprocess.Popen([str(binary), 'session'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)
                auth = {}
                def request(command, **params):
                    agent.stdin.write(json.dumps({'version': 1, 'id': 1, 'command': command, 'params': params, **auth}) + '\n')
                    agent.stdin.flush()
                    ready = select.select([agent.stdout], [], [], 8)[0]
                    assert ready, 'Agent did not respond'
                    return json.loads(agent.stdout.readline())
                def pending():
                    data.clear()
                    result = request('access_request', vault_id=vault, scope={'operation': 'read', 'resources': [field]}, lifetime_seconds=60, label='Synthetic build agent')['result']
                    assert result['state'] == 'pending', result
                    return result['request_id']
                master, slave = pty.openpty()
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 26, columns, 0, 0))
                before = termios.tcgetattr(slave)
                human = subprocess.Popen([str(binary), 'approve'], stdin=slave, stdout=slave, stderr=slave, env=env)
                data = bytearray()
                def until(text, timeout=12):
                    deadline = time.monotonic() + timeout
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
                    until(b'Waiting for agent requests')
                    rid = pending()
                    until(b'Synthetic build agent')
                    step(b'\r', b'Unlock to approve')
                    preview = '\n'.join(qa.screen(data, width=columns))
                    assert 'Vault: Approval Demo' in preview and 'Request expires' in preview and 'Scope: read 1' in preview
                    assert 'Master password' not in preview and 'API token' not in preview
                    shot('locked-review')
                    step(b'\x1b[F\r', b'Denied')
                    assert request('access_status', request_id=rid)['result']['state'] == 'denied'

                    if args.check_expiry and columns == 90:
                        rid = pending()
                        until(b'Synthetic build agent')
                        step(b'\r', b'Unlock to approve')
                        data.clear()
                        until(b'Request ended', timeout=130)
                        assert request('access_status', request_id=rid)['result']['state'] == 'expired'
                        shot('expired')
                        step(b'\r', b'Waiting for agent requests')

                    rid = pending()
                    until(b'Synthetic build agent')
                    step(b'\r', b'Unlock to approve')
                    step(b'\x1b[F\x1b[A\r', b'Master password')
                    step(b'password123', b'***********')
                    assert b'password123' not in data
                    shot('masked-password')
                    step(b'\r', b'Review agent access')
                    assert request('access_status', request_id=rid)['result']['state'] == 'pending'
                    # Back is selected by default; password Enter never approves.
                    shot('review')
                    step(b'\x1b[H', b'Build server / API token')
                    shot('scope')
                    # End selects Deny. Move once up to explicitly select Approve.
                    step(b'\x1b[F\x1b[A\r', b'Approved')
                    receipt = request('access_status', request_id=rid)['result']
                    assert receipt['state'] == 'approved'
                    auth.update(vault_id=receipt['vault_id'], session=receipt['session'])
                    assert request('field_value', entry_id=entry, id=field)['result']['value'] == 'synthetic-approved-value'
                    assert request('field_value', entry_id=entry, id=other)['ok'] is False
                    assert b'synthetic-approved-value' not in data
                    shot('approved')
                    step(b'\r', b'Revoke access')
                    step(b'\x1b[F\r', b'Access revoked')
                    assert request('access_status', request_id=rid)['result']['state'] == 'revoked'
                    assert request('field_value', entry_id=entry, id=field)['ok'] is False
                    auth.clear()
                    rid = pending()
                    until(b'Synthetic build agent')
                    step(b'\r', b'Review agent access')
                    step(b'\x1b[F\r', b'Denied')
                    assert request('access_status', request_id=rid)['result']['state'] == 'denied'
                    rid = pending()
                    until(b'Synthetic build agent')
                    step(b'\r', b'Review agent access')
                    step(b'\x1b[F\x1b[A\r', b'Approved')
                    assert request('access_status', request_id=rid)['result']['state'] == 'approved'
                    os.write(master, b'\x1b')
                    human.wait(timeout=8)
                    assert human.returncode == 0
                    deadline = time.monotonic() + 3
                    while request('access_status', request_id=rid)['result']['state'] != 'expired':
                        assert time.monotonic() < deadline
                        time.sleep(.05)
                    assert termios.tcgetattr(slave) == before
                    print(f'CLI approval acceptance passed at {columns} columns, without GUI.')
                finally:
                    for process in [human, agent]:
                        if process.poll() is None:
                            process.kill()
                        process.wait()
                    os.close(master)
                    os.close(slave)
        finally:
            core.stdin.close()
            core.wait(timeout=8)


if __name__ == '__main__':
    main()
