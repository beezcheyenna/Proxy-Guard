#!/usr/bin/env python3
"""Replace the actual release with the candidate on a disconnected router."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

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
release = 4
package = (f'luci-app-proxy-guard-2.1.0-r{release}_x86_64.apk' if apk else
           f'luci-app-proxy-guard_2.1.0-{release}_x86_64.ipk')
released = 'luci-app-proxy-guard-1.0.2-r1.apk' if apk else 'luci-app-proxy-guard_1.0.2-1_all.ipk'
keys = Path('/tmp/pg-test-replacement-keys')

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

def install(path, label):
    if apk:
        command = ['apk', '--no-network', '--repositories-file', '/dev/null', '--keys-dir', str(keys)]
        command += ['add']
        if label == 'reinstall':
            command.insert(1, '--force-reinstall')
    else:
        command = ['opkg']
        if label == 'rollback':
            command.append('--force-downgrade')
        elif label == 'reinstall':
            command.append('--force-reinstall')
        command.append('install')
    outcome = subprocess.run([*command, str(path)], text=True, capture_output=True, timeout=220)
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
    old = stage / 'old102' / released
    new = stage / package
    if apk:
        keys.mkdir(mode=0o700)
        shutil.copyfile(old.parent / 'proxy-guard-local.pem', keys / 'old.pem')
        shutil.copyfile(stage / 'proxy-guard-local.pem', keys / 'new.pem')
    release_hash = 'c5e0ddf40de2034fa6d883f670533300a038cf0350e66913c31b555efaf9d691' if apk else '67d72d5f980dedc9f872ab663f59d40650bbdd6e3c02e5be22bbe85959eba710'
    assert digest(old) == release_hash and digest(new) != release_hash
    registration = subprocess.run(['ubus','list','proxy_guard'],text=True,capture_output=True,timeout=8)
    (export/'starting-rpc-registration.txt').write_text(registration.stdout+registration.stderr)
    assert 'proxy_guard' not in registration.stdout.splitlines()
    assert not Path('/usr/libexec/rpcd/proxy_guard').exists(), 'clean base must not include Proxy Guard'
    protected_configs = [Path('/etc/config') / filename for filename in
                         ('network', 'firewall', 'dhcp', 'passwall')]
    previous = {path: digest(path) for path in protected_configs}
    install(old, 'release')
    checked(state().get('enforcement') == 'off', 'published 1.0.2 package installs disabled in a clean firmware')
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
    checked(all(echoes()), 'published 1.0.2 allows actual IPv4/IPv6 TCP/UDP')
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
                install(new, 'replacement')
            finally:
                finished = time.monotonic()
                timing['installer_finished'] = finished
                timing_path.write_text(json.dumps(timing, indent=2) + '\n')
            wait(lambda: sampled_after(finished), 40)
            wait(lambda: state().get('api', {}).get('count') == 1, 30)
            observed = current_request(request_id)
            checked(uuid_value() == credential and observed['owner'] == active['owner'] and
                    observed['until_uptime'] == active['until_uptime'],
                    'native upgrade keeps the same API owner, request and original deadline')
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
    checked(state().get('version') == '2.1.0' and state().get('package_release') == release and
            run('/usr/libexec/proxy-guard-core', 'check').strip() == '2.1.0',
            'running core and RPC report version 2.1.0')
    response = call(credential, 'cancel', {'request_id':request_id})
    assert response.get('ok'), response
    wait(lambda: state()['enforcement'] == 'allowing', 70)
    checked(all(echoes()), 'actual IPv4/IPv6 TCP/UDP resume after cancelling the retained API request')
    for label, path, version in [('reinstall', new, '2.1.0'), ('rollback', old, '1.0.2')]:
        install(path, label)
        wait(lambda: state()['enforcement'] == 'allowing', 100)
        if label == 'reinstall':
            log = run('logread')
            load_errors = [line for line in log.splitlines()
                           if 'proxy-guard' in line.lower() and
                           ('No such file or directory' in line or 'not found:' in line)
                           and ('/usr/lib/proxy-guard/' in line or
                                "module 'proxy-guard." in line)]
            if load_errors:
                raise AssertionError(('service load errors during replacement', load_errors))
            print('PASS force-reinstall has no service script or module load errors', flush=True)
        checked(state().get('version') == version and uuid_value() == credential and
                all(run('uci','-q','get','proxy_guard.main.' + k).strip() == v for k,v in options.items()),
                label + ' retains configuration, API owner and version')
        checked(all(echoes()) and all(digest(p) == expected for p,expected in previous.items()),
                label + ' restores all flows with other configurations intact')
    checked(not any(Path(p).exists() for p in ['/usr/libexec/proxy-guard-core',
            '/usr/lib/lua/proxy_guard_native.so','/usr/lib/ucode/proxy_guard_observe.so']),
            'rollback removes all native 2.1.0 files')
    (export / 'replacement-result.json').write_text(json.dumps({
        'release_sha256':release_hash, 'candidate_sha256':digest(new),
        'installer_started':started, 'installer_finished':finished, 'samples_during':len(during),
        'api_expires_uptime':observed['until_uptime']
    }, indent=2))

def pending_reinstall(phase):
    """Begin a real LuCI trial on a fresh 2.1.0 guest and replace the package."""
    assert phase in ('natural', 'hold', 'committed', 'rollback', 'unreadable', 'busy')
    if phase == 'busy':
        assert apk, 'busy pre-upgrade test requires apk'
    for family in ('-4', '-6'):
        assert not run('ip', family, 'route', 'show', 'default').strip()

    def rpc(obj, op, data):
        return json.loads(run('ubus', '-S', '-t', '25', 'call', obj, op, json.dumps(data)))

    config = Path('/etc/config/proxy_guard')
    setup = Path('/etc/proxy-guard/setup')
    pending = setup / 'pending.json'
    confirmed = setup / 'confirmed'
    before = digest(config)
    assert before == digest(confirmed) and not pending.exists()
    sid = rpc('session', 'login', {'username': 'root', 'password': ''})['ubus_rpc_session']
    draft = dict(ubus_rpc_session=sid, config='proxy_guard', section='main',
                 values=dict(enabled='1', mode='monitor', setup_complete='1',
                             passwall_watch='0', api_enabled='0'))
    run('ubus', 'call', 'uci', 'set', json.dumps(draft))
    args = dict(ubus_rpc_session=sid, confirm_flow=True)
    assert rpc('proxy_guard', 'apply', args).get('confirmation_required')
    wait(lambda: (rpc('proxy_guard', 'setup_info', args).get('transaction') or {})
         .get('phase') == 'confirming', 58)
    if phase != 'natural':
        run('/etc/init.d/proxy-guard-setup', 'stop')
    candidate = digest(config)
    trial = json.loads(pending.read_text())
    assert trial['phase'] == 'confirming' and before != candidate and before == digest(confirmed)
    if phase == 'committed':
        trial['phase'] = 'committing'
        pending.write_text(json.dumps(trial))
    elif phase == 'rollback':
        trial.update(phase='rollback_pending', rollback_reason='user_cancelled')
        pending.write_text(json.dumps(trial))
    elif phase == 'unreadable':
        pending.write_text('{truncated')
    if apk:
        command = ['apk', '--force-reinstall', '--no-network', '--repositories-file',
                   '/dev/null', '--keys-dir', str(stage), 'add', str(stage / package)]
    else:
        command = ['opkg', '--force-reinstall', 'install', str(stage / package)]
    if phase == 'busy':
        # Hold the worker lock past the UCI restore. The installer must keep
        # the journal until it can reconcile the restored rules.
        import fcntl
        with Path('/var/lock/proxy-guard.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with subprocess.Popen(command, text=True, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as installer:
                try:
                    wait(lambda: digest(config) == before or installer.poll() is not None, 45)
                    time.sleep(1)
                    deferred = (installer.poll() is None and digest(config) == before and
                                pending.exists() and json.loads(pending.read_text()).get('phase') == 'rollback_pending' and
                                not Path('/var/run/proxy-guard/removing').exists())
                finally:
                    fcntl.flock(lock, fcntl.LOCK_UN)
                try:
                    stdout, stderr = installer.communicate(timeout=220)
                except subprocess.TimeoutExpired:
                    installer.kill()
                    installer.communicate()
                    raise
                outcome = subprocess.CompletedProcess(command, installer.returncode, stdout, stderr)
    else:
        outcome = subprocess.run(command, text=True, capture_output=True, timeout=220)
    (export / 'trial-installer.txt').write_text(outcome.stdout + outcome.stderr)
    if phase == 'busy':
        checked(deferred, 'busy pre-upgrade retains the rollback journal and defers removal')
    expected = candidate if phase == 'committed' else before
    record = dict(phase=phase, package=digest(stage / package), rc=outcome.returncode,
                  matches=expected == digest(config) == digest(confirmed) and not pending.exists(),
                  candidate_retained=candidate == digest(config), baseline_restored=before == digest(config))
    print('RECORD ' + json.dumps(record), flush=True)
    checked(outcome.returncode == 0 and record['matches'] and
            run('/usr/libexec/proxy-guard-core', 'check').strip() == '2.1.0',
            'force-reinstall respects the confirmation decision for ' + phase)
    run('ubus', 'call', 'session', 'destroy', json.dumps({'ubus_rpc_session':sid}), check=False)

if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--pending-reinstall':
        pending_reinstall(sys.argv[2])
    else:
        main()
