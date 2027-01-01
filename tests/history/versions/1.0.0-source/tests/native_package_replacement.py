#!/usr/bin/env python3
"""Replace the actual release with the candidate on a disconnected router."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json
import hashlib
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
import uuid

from native_heartbeat_api import call, confirm_change, run, state, uci, uuid_value, wait

assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
export = Path('/mnt/pg-evidence')
assert export.is_mount()
stage = Path('/mnt/pg-test')
request_state = Path('/var/run/proxy-guard/api-requests.json')
apk = shutil.which('apk') is not None
package = 'luci-app-proxy-guard-1.0.0-r8.apk' if apk else 'luci-app-proxy-guard_1.0.0-8_all.ipk'

wire_code = """
import concurrent.futures, json, socket, sys, time, uuid

def exchange(family, transport, address):
    with socket.socket(family, transport) as conn:
        conn.settimeout(1.6)
        nonce = uuid.uuid4().hex.encode()
        try:
            conn.bind(('10.77.0.2' if family == socket.AF_INET else 'fd77:88::2', 0))
            conn.connect((address, 23456))
            conn.sendall(nonce)
            received = conn.recv(65)
            while transport == socket.SOCK_STREAM and received and len(received) < len(nonce):
                part = conn.recv(65)
                if not part:
                    break
                received += part
            return received == nonce
        except OSError:
            return False

cases = [(family, transport, address) for family, address in
         [(socket.AF_INET, '9.9.9.9'), (socket.AF_INET6, '2001:4860:99::9')]
         for transport in (socket.SOCK_STREAM, socket.SOCK_DGRAM)]
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    while True:
        started = time.monotonic()
        result = list(pool.map(lambda row: exchange(*row), cases))
        print(json.dumps({'start': started, 'end': time.monotonic(), 'echo': result}), flush=True)
        if 'once' in sys.argv:
            break
        time.sleep(.15)
"""

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def checked(value, description):
    assert value, description
    print('PASS ' + description, flush=True)

def install(path, replacing=False):
    if apk:
        command = ['apk', '--no-network', '--repositories-file', '/dev/null', '--allow-untrusted', 'add']
    else:
        command = ['opkg', 'install']
    if replacing:
        command.insert(1,'--force-reinstall')
    outcome = subprocess.run([*command, str(path)], text=True, capture_output=True, timeout=220)
    label = 'replacement' if replacing else 'release'
    (export / (label + '-installer.txt')).write_text(outcome.stdout + outcome.stderr)
    assert outcome.returncode == 0, (label, outcome.returncode)

def current_request(identifier):
    rows = json.loads(request_state.read_text())['items']
    return next(item for item in rows if item['id'] == identifier)

def echo_command():
    return ['ip', 'netns', 'exec', 'pglan', 'python3', '-u', '-c', wire_code]

def echoes():
    return json.loads(run(*echo_command(), 'once'))['echo']

def main():
    old = stage / 'released-r8' / package
    new = stage / package
    release_hash = '3fdfa9cc8ae69140e6e955b344de6bdc1f597f9b94e144c0b3d15454dc82cfc5' if apk else '25a18ac18ffae2de76c9b91ce8341a660c3fb5e662b3a1b2587b9e16b2710bc9'
    assert digest(old) == release_hash and digest(new) != release_hash
    registration = subprocess.run(['ubus','list','proxy_guard'],text=True,capture_output=True,timeout=8)
    (export/'starting-rpc-registration.txt').write_text(registration.stdout+registration.stderr)
    assert 'proxy_guard' not in registration.stdout.splitlines()
    assert not Path('/usr/libexec/rpcd/proxy_guard').exists(), 'clean base must not include Proxy Guard'
    protected_configs = [Path('/etc/config') / filename for filename in
                         ('network', 'firewall', 'dhcp', 'passwall')]
    previous = {path: digest(path) for path in protected_configs}
    install(old)
    checked(state().get('enforcement') == 'off', 'published R8 package installs disabled in a clean firmware')
    options = {'enabled':'1', 'mode':'guard', 'check_mode':'public', 'setup_complete':'1',
               'proxy_client':'passwall', 'client_auto_ports':'1', 'passwall_watch':'0',
               'boot_guard':'0', 'startup_grace':'0', 'public_hb_timeout':'4',
               'public_hb_recover':'1', 'exit_check':'1', 'expected_exit4':'9.9.9.9',
               'schedule_enabled':'0', 'udp_check':'0', 'api_enabled':'1'}
    for option, values in {'interfaces':['br-lan'], 'sources4':['10.77.0.2/32'],
                           'sources6':['fd77:88::2/128'], 'local4':['10.77.0.0/24'],
                           'local6':['fd77:88::/64']}.items():
        key = 'proxy_guard.main.' + option
        run('uci', '-q', 'delete', key, check=False)
        for item in values:
            run('uci', 'add_list', key + '=' + item)
    uci(options)
    confirm_change()
    wait(lambda: state()['enforcement'] == 'allowing', 90)
    checked(all(echoes()), 'published R8 allows actual IPv4/IPv6 TCP/UDP')
    credential = wait(uuid_value, 25)
    request_id = str(uuid.uuid4())
    response = call(credential, 'block', {'request_id':request_id, 'seconds':300})
    assert response.get('ok'), response
    active = current_request(request_id)
    checked(state()['enforcement'] == 'blocked' and not any(echoes()), 'actual API request blocks every test flow before replacement')
    wire_path = export / 'replacement-wire.jsonl'
    timing_path = export / 'replacement-timing.json'

    def wire_samples():
        return [json.loads(line) for line in wire_path.read_text().splitlines(keepends=True)
                if line.endswith('\n')]

    def sampled_after(uptime):
        rows = wire_samples()
        return rows and rows[-1]['end'] >= uptime

    with wire_path.open('w') as output, (export / 'replacement-wire.stderr').open('wb') as stderr:
        pump = subprocess.Popen(echo_command(), stdout=output, stderr=stderr)
        try:
            first = wait(wire_samples, 40)[0]
            assert not any(first['echo']), ('API blocked sample before replacement', first)
            started = time.monotonic()
            timing = {'installer_started': started, 'warmup_sample': first}
            try:
                install(new, replacing=True)
            finally:
                finished = time.monotonic()
                timing['installer_finished'] = finished
                timing_path.write_text(json.dumps(timing, indent=2) + '\n')
            wait(lambda: sampled_after(finished), 40)
            wait(lambda: state().get('api', {}).get('count') == 1, 30)
            observed = current_request(request_id)
            checked(uuid_value() == credential and observed['owner'] == active['owner'] and
                    observed['until_uptime'] == active['until_uptime'],
                    'native reinstall keeps the same API owner, request and original deadline')
            checked(state().get('enforcement') == 'blocked' and not any(echoes()),
                    'actual data remains closed after native replacement of the package')
        finally:
            if pump.poll() is None:
                pump.send_signal(signal.SIGTERM)
            pump.wait(timeout=10)
    samples = wire_samples()
    during = [row for row in samples if row['start'] <= finished and row['end'] >= started]
    timing.update(wire_rounds=len(samples), samples_during=len(during),
                  first_during=during[0] if during else None,
                  last_during=during[-1] if during else None)
    timing_path.write_text(json.dumps(timing, indent=2) + '\n')
    checked(bool(during) and during[0]['start'] <= started + .5 and during[-1]['end'] >= finished - .5,
            'the packet workload spans the full measured package replacement')
    checked(not any(any(row['echo']) for row in during),
            'real test flows receive no reply during package replacement while API block is active')
    checked(all(digest(path) == value for path, value in previous.items()),
            'both packages preserve network, firewall, DNS and proxy-client configuration')
    manifest = json.loads((stage / 'runtime-manifest.json').read_text())['files']
    checked(all(digest(Path(name)) == expected for name, expected in manifest.items()),
            'installed candidate uses the manifest hashes including both LuCI pages and five catalogs')
    checked(all(run('uci', '-q', 'get', 'proxy_guard.main.' + k).strip() == v
                for k, v in options.items()),
            'the package manager preserved the committed protection settings')
    response = call(credential, 'cancel', {'request_id':request_id})
    assert response.get('ok'), response
    wait(lambda: state()['enforcement'] == 'allowing', 70)
    checked(all(echoes()), 'actual IPv4/IPv6 TCP/UDP resume after cancelling the retained API request')
    (export / 'replacement-result.json').write_text(json.dumps({
        'release_sha256':release_hash, 'candidate_sha256':digest(new),
        'installer_started':started, 'installer_finished':finished, 'samples_during':len(during),
        'api_expires_uptime':observed['until_uptime']
    }, indent=2))

if __name__ == '__main__':
    main()
