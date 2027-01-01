#!/usr/bin/env python3
"""Run both native client modes with a verified disabled baseline between them."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import time
import traceback

OUT = Path('/mnt/pg-evidence')
ROOT = OUT / 'client-pair'
CONFIG = Path('/etc/config')
RUNTIME = Path('/var/run/proxy-guard')
SETUP = Path('/etc/proxy-guard/setup')
SCRIPT = Path(__file__).with_name('native_client_guard.py')
OFFICIAL_OBSERVATION = Path(__file__).with_name('native_client_official_observation.py')
OFFICIAL_OBSERVATION_SHA = '5201cd2ec9c3755a732f212a608e558156b17259d7e9fe11e7c72aded7823d2b'
WEB_PREFIX = Path(__file__).with_name('native_client_web_prefix.py')
WEB_PREFIX_SHA = '58fe70ff0bb49e5ccd421e15058e4bda0f983eb85a648573a3a82d3df477cfb6'
WEB_PLAN_SHA = 'c78a9ca73237a984d88075e9418112351ce7d8e8cfc55bcfb23f1f4bc57343a3'
WEB_PREFIX_SCOPE = 'initial-fault-recovery'
MODES = ('public', 'web')
ROOT_OUTPUTS = ('automatic-proxy.json', 'management-http.txt', 'recovery-wire.jsonl',
                'third-party-coverage.json', 'recovery-same-frame.jsonl', 'stability-continuation.json')
TMP_OUTPUTS = {
    'pg-integration-result.json': 'integration.json',
    'pg-runtime71.json': 'pg-runtime71.json',
    'pg-first-blocked-status.json': 'pg-first-blocked-status.json',
    'pg-completed-failure-status.json': 'pg-completed-failure-status.json',
    'pg-native-flow-history.jsonl': 'pg-native-flow-history.jsonl',
    'pg-native-dns-history.jsonl': 'pg-native-dns-history.jsonl',
    'pg-native-status-history.jsonl': 'pg-native-status-history.jsonl',
}


def run(*args, timeout=20):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError((args[:3], result.returncode, result.stderr[-1000:]))
    return result.stdout


def rpc(obj, method, payload=None):
    reply = json.loads(run('ubus', '-t', '15', 'call', obj, method,
                           json.dumps(payload or {}), timeout=22) or '{}')
    if reply.get('ok') is False:
        raise RuntimeError((obj, method, reply.get('error')))
    return reply


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def committed_config():
    if run('uci', '-q', 'changes', 'proxy_guard').strip():
        raise RuntimeError('The global UCI cursor has unapplied Proxy Guard changes')
    return rpc('uci', 'get', {'config': 'proxy_guard'})['values']


def foreign_configs():
    return {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(CONFIG.iterdir()) if path.is_file() and path.name != 'proxy_guard'}


def nft_tables(*prefix):
    data = json.loads(run(*prefix, 'nft', '-j', 'list', 'tables'))['nftables']
    return sorted([item['table']['family'], item['table']['name']]
                  for item in data if 'table' in item)


def disabled_state(expected, foreign):
    view = rpc('proxy_guard', 'status', {'live': True})
    setup = rpc('proxy_guard', 'setup_info')
    current = committed_config()
    other = foreign_configs()
    local_tables = nft_tables()
    wan_tables = nft_tables('ip', 'netns', 'exec', 'pgwan')
    paths = [
        SETUP / 'pending.json', SETUP / 'trial-expected', SETUP / 'trial-previous',
        RUNTIME / 'setup-apply-request', RUNTIME / 'health-intent.json',
        RUNTIME / 'recovery-hold.json', RUNTIME / 'update-guard.active',
        Path('/etc/proxy-guard/fw4-guard.nft'),
    ]
    markers = [str(path) for path in paths if path.exists()]
    owned_tables = [name for _, name in local_tables
                    if name.startswith('proxy_guard') or name == '__proxy_guard_preflight']
    changed = sorted(name for name in other.keys() | foreign.keys()
                     if other.get(name) != foreign.get(name))
    problems = []
    if view.get('enabled') is not False or view.get('enforcement') != 'off' or view.get('firewall_present') is not False:
        problems.append('native live status does not confirm disabled')
    if setup.get('active_enabled') is not False or setup.get('transaction') or markers:
        problems.append('setup or recovery state is still active')
    if owned_tables or any(name == 'pg_fixture_outage' for _, name in wan_tables):
        problems.append('prior guard or isolated fixture outage rule still exists')
    if expected != current:
        problems.append('committed Proxy Guard settings differ from the first baseline')
    if changed:
        problems.append('foreign UCI settings differ from the first baseline')
    return {'ready': not problems, 'problems': problems,
            'status': view, 'setup_active_enabled': setup.get('active_enabled'),
            'pending_phase': (setup.get('transaction') or {}).get('phase'),
            'last_setup_result': setup.get('last_result'), 'markers': markers,
            'router_tables': local_tables, 'fixture_wan_tables': wan_tables,
            'changed_foreign_configs': changed, 'committed_matches': current == expected}


def restore_disabled(expected):
    current = committed_config()
    if set(current) != {'main'} or set(expected) != {'main'}:
        raise RuntimeError('Unexpected Proxy Guard sections require a fresh fixture')
    values = {key: value for key, value in expected['main'].items() if not key.startswith('.')}
    if values.get('enabled') != '0':
        raise RuntimeError('The original committed fixture must be disabled')
    login = Path(os.environ.get('PG_TEST_LOGIN', '/tmp/pg-latest-login.json'))
    auth = json.loads(login.read_text())
    session = rpc('session', 'login', {'username': 'root', 'password': auth['password']})['ubus_rpc_session']
    draft = {'ubus_rpc_session': session, 'config': 'proxy_guard', 'section': 'main'}
    for key in sorted(current['main']):
        if not key.startswith('.') and key not in values:
            rpc('uci', 'delete', {**draft, 'option': key})
    rpc('uci', 'set', {**draft, 'values': values})
    applied = rpc('proxy_guard', 'apply', {'ubus_rpc_session': session, 'confirm_flow': True})
    if not applied.get('queued') or applied.get('confirmation_required') is not False:
        raise RuntimeError('The supported disabled apply did not accept the baseline')


def remove_fixture_outage():
    namespace = ('ip', 'netns', 'exec', 'pgwan')
    if ['inet', 'pg_fixture_outage'] not in nft_tables(*namespace):
        return False
    # The verified initial baseline proves this table did not exist before
    # the first test. It can be left behind by an assertion during its fault.
    run(*namespace, 'nft', 'delete', 'table', 'inet', 'pg_fixture_outage')
    return True


def exact_bytes(connection, length):
    parts = bytearray()
    while len(parts) < length:
        piece = connection.recv(length - len(parts))
        if not piece:
            raise OSError('short TCP DNS response')
        parts.extend(piece)
    return bytes(parts)


def dns_query(destination, tcp):
    family = socket.AF_INET6 if ':' in destination else socket.AF_INET
    source = 'fd77:88::2' if family == socket.AF_INET6 else '10.77.0.2'
    request = secrets.token_bytes(2) + struct.pack('!HHHHH', 0x100, 1, 0, 0, 0)
    for label in (secrets.token_hex(6).encode(), b'proxy-guard-fixture', b'example', b'com'):
        request += bytes([len(label)]) + label
    request += b'\x00' + struct.pack('!HH', 1, 1)
    try:
        with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as connection:
            connection.settimeout(5)
            connection.bind((source, 0))
            connection.connect((destination, 53))
            if tcp:
                connection.sendall(struct.pack('!H', len(request)) + request)
                size = struct.unpack('!H', exact_bytes(connection, 2))[0]
                answer = exact_bytes(connection, size)
            else:
                connection.sendall(request)
                answer = connection.recv(4096)
        return (len(answer) > 12 and answer[:2] == request[:2] and
                bool(answer[2] & 0x80) and (answer[3] & 15) == 0 and
                bool(struct.unpack_from('!H', answer, 6)[0]) and
                socket.inet_aton('9.9.9.9') in answer[12:])
    except OSError:
        return False


def fixture_checks(client):
    profile = json.loads(run('ucode', '/usr/lib/proxy-guard/inspect-client.uc', client))
    port = profile.get('socks_port')
    if profile.get('client') != client or profile.get('available') is not True or not isinstance(port, int) or not 1 <= port <= 65535:
        return {'ready': False, 'profile_available': False}
    owner = json.loads(run('ucode', '/usr/lib/proxy-guard/inspect-services.uc', 'socks_owner', client, str(port)))
    if not owner or owner['client'] != client:
        return {'ready': False, 'profile_available': True, 'socks_port': port, 'socks_owner': owner}
    dns = json.loads(run('ip', 'netns', 'exec', 'pglan', sys.executable, '-B', str(Path(__file__)), '--fixture-dns'))
    if not all(dns.values()):
        return {'ready': False, 'dns': dns, 'socks_port': port, 'socks_owner': owner}
    command = ['curl', '-q', '--silent', '--show-error', '--fail', '--proto', '=https',
               '--proxy', f'socks5h://127.0.0.1:{port}', '--noproxy', '',
               '--connect-timeout', '6', '--max-time', '9']
    credentials = None
    if profile.get('socks_auth_file'):
        auth = json.loads(Path(profile['socks_auth_file']).read_text())
        credentials = 'proxy-user = ' + json.dumps(auth['username']+':'+auth['password'],ensure_ascii=False) + '\n'
        command.extend(['--config', '-'])
    reply = subprocess.run([*command, 'https://api.ipify.org/'], input=credentials, capture_output=True, text=True, timeout=13)
    correct = reply.returncode == 0 and reply.stdout.strip() == '9.9.9.9'
    return {'ready': correct, 'dns': dns, 'socks_port': port, 'socks_owner': owner,
            'required': profile.get('required'), 'fixture_https_exit': reply.returncode,
            'fixture_ipv4_matched': correct}


def baseline(directory, client, expected, foreign, require_reset=False):
    directory.mkdir()
    end = time.monotonic() + 105
    while time.monotonic() < end:
        record = {'started': time.monotonic()}
        ready = False
        try:
            view = disabled_state(expected, foreign)
            record['barriers'] = view
            if require_reset and (view.get('last_setup_result') or {}).get('reason') != 'explicit_off':
                view['ready'] = False
                view['problems'].append('explicit disabled apply has not settled')
            if view['ready']:
                fixture = fixture_checks(client)
                record['fixture'] = fixture
                if fixture.get('ready') is True:
                    verified = disabled_state(expected, foreign)
                    record['verified_after_traffic'] = verified
                    ready = verified['ready']
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as issue:
            record['error'] = str(issue)
        record['finished'] = time.monotonic()
        with (directory / 'checks.jsonl').open('a') as file:
            file.write(json.dumps(record) + '\n')
        if ready:
            write_json(directory / 'verified.json', record)
            shutil.copyfile(CONFIG / 'proxy_guard', directory / 'proxy_guard.uci')
            write_json(directory / 'foreign-sha256.json', foreign_configs())
            return fixture
        time.sleep(1)
    raise RuntimeError('Disabled rules, transaction state or actual DNS and SOCKS baseline did not settle')


def preserve_mode(directory):
    for name in ROOT_OUTPUTS:
        source = OUT / name
        if source.is_file():
            shutil.move(source, directory / name)
    for source_name, destination in TMP_OUTPUTS.items():
        source = Path('/tmp', source_name)
        if source.is_file():
            shutil.move(source, directory / destination)


def live_group_members(session_id):
    members = []
    pglan = 'net:[%d]' % Path('/var/run/netns/pglan').stat().st_ino
    for path in Path('/proc').glob('[0-9]*/stat'):
        try:
            fields = path.read_text().rsplit(') ', 1)[1].split()
            state, parent, process_group, session = fields[:4]
        except (OSError, IndexError, ValueError):
            continue
        if state in ('Z', 'X') or session != str(session_id):
            continue

        def link(name):
            try:
                return str((path.parent / name).readlink())
            except OSError:
                return None

        try:
            raw = (path.parent / 'cmdline').read_bytes()
        except OSError:
            raw = b''
        argv = [item.decode(errors='replace') for item in raw.split(b'\x00') if item]
        argv0 = argv[0] if argv else ''
        interface = link('ns/net')
        known_script = next((arg for arg in argv[1:]
                             if arg.startswith(('/usr/share/', '/mnt/pg-test/', '/etc/init.d/'))), None)
        test_owned = (int(path.parent.name) == session_id or interface == pglan or
                      bool(known_script and known_script.startswith('/mnt/pg-test/')) or
                      argv[1:4] == ['netns', 'exec', 'pglan'])
        members.append({'pid': int(path.parent.name), 'parent': int(parent), 'process_group': int(process_group),
                        'session': int(session), 'state': state, 'start_ticks': fields[19],
                        'executable': link('exe'), 'network_namespace': interface, 'test_owned': test_owned,
                        'argv0': argv0, 'known_script_path': known_script,
                        'command_sha256': hashlib.sha256(raw).hexdigest()})
    return members


def process_cleanup(session_id, evidence, failed):
    began = time.monotonic()
    original = live_group_members(session_id)
    members = original
    deadline = began + 4
    while any(failed or row['test_owned'] for row in members) and time.monotonic() < deadline:
        time.sleep(.2)
        members = live_group_members(session_id)
    checks = {'process_group_drained': not members,
              'test_processes_drained': not any(row['test_owned'] for row in members)}
    write_json(evidence, {'session': session_id, 'started': began, 'finished': time.monotonic(),
                          'initial_members': original, 'remaining_members': members, **checks})
    return checks


def native_mode_script(mode, env):
    official = env.pop('PG_TEST_OFFICIAL_OBSERVATION', None)
    requested = env.pop('PG_TEST_WEB_COVERAGE', None)
    plan = env.pop('PG_TEST_WEB_PLAN_SHA256', None)
    if mode == 'public':
        if official is None:
            return SCRIPT, 'full'
        if official != 'bounded' or hashlib.sha256(OFFICIAL_OBSERVATION.read_bytes()).hexdigest() != OFFICIAL_OBSERVATION_SHA:
            raise RuntimeError('The official stability observation fixture did not match its expected scope or digest')
        env['PG_TEST_OFFICIAL_OBSERVATION'] = official
        return OFFICIAL_OBSERVATION, 'full'
    if requested is None and plan is None:
        return SCRIPT, 'full'
    if requested != WEB_PREFIX_SCOPE or plan != WEB_PLAN_SHA:
        raise RuntimeError('The shortened third-party run needs the approved coverage plan')
    if hashlib.sha256(WEB_PREFIX.read_bytes()).hexdigest() != WEB_PREFIX_SHA:
        raise RuntimeError('The installed third-party test fixture digest did not match')
    env.update(PG_TEST_WEB_COVERAGE=requested, PG_TEST_WEB_PLAN_SHA256=plan)
    return WEB_PREFIX, WEB_PREFIX_SCOPE


def run_mode(case, client, mode):
    directory = ROOT / mode
    directory.mkdir()
    assert not any((OUT / name).exists() for name in ROOT_OUTPUTS)
    assert not any(Path('/tmp', name).exists() for name in TMP_OUTPUTS)
    env = {**os.environ, 'PG_TEST_CHECK_MODE': mode}
    script, coverage = native_mode_script(mode, env)
    started = time.monotonic()
    print(f'Running native {mode} assertions', flush=True)
    timed_out = False
    try:
        with (directory / 'guest.log').open('w') as log:
            args = [sys.executable, '-B', '-u', str(script), case, client]
            worker = subprocess.Popen(args, env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                exit_code = worker.wait(timeout=1320)
            except subprocess.TimeoutExpired:
                # The disposable guest will shut down after export. Leave any
                # process still running untouched and require a separate guest.
                exit_code = 124
                timed_out = True
                print(f'Native mode {mode} timed out before its assertions exited', flush=True)
            cleanup = process_cleanup(worker.pid, directory / 'process-group.json', failed=exit_code != 0)
    finally:
        if not timed_out:
            preserve_mode(directory)
    native = directory / 'integration.json'
    try:
        inner = json.loads(native.read_text()) if native.is_file() else {}
    except ValueError:
        inner = {}
    passed = exit_code == 0 and inner.get('ok') is True and inner.get('case') == case
    result = {'status': 'passed' if passed else 'failed', 'exit': exit_code, 'ok': passed,
              'seconds': round(time.monotonic() - started, 3), 'checks': len(inner.get('checks') or []),
              **cleanup, 'timed_out': timed_out, 'evidence': str(directory.relative_to(OUT)),
              'coverage_scope': coverage, 'assertion_script_sha256': hashlib.sha256(script.read_bytes()).hexdigest()}
    write_json(directory / 'result.json', result)
    print('PASS' if passed else 'FAIL', mode, result, flush=True)
    return result


def main(case, client):
    assert os.geteuid() == 0 and OUT.is_mount() and Path('/.proxy-guard-test-root').is_file()
    assert Path('/etc/pgvm-fixture').is_file() and Path('/etc/openwrt_release').is_file()
    assert client in ('passwall', 'passwall2', 'nikki', 'homeproxy', 'openclash')
    ROOT.mkdir()
    result = {'ok': False, 'case': case, 'client': client, 'mode_order': list(MODES),
              'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
              'native_script_sha256': hashlib.sha256(SCRIPT.read_bytes()).hexdigest(),
              'wrapper_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'modes': {mode: {'status': 'needs-fresh'} for mode in MODES},
              'reset': {'status': 'not-started'}}
    try:
        original = committed_config()
        foreign = foreign_configs()
        write_json(ROOT / 'original-committed.json', original)
        write_json(ROOT / 'original-foreign-sha256.json', foreign)
        shutil.copyfile(CONFIG / 'proxy_guard', ROOT / 'original-proxy_guard.uci')
        if set(original) != {'main'} or original['main'].get('enabled') != '0':
            raise RuntimeError('The first mode requires an originally disabled native installation')
        initial = baseline(ROOT / 'baseline', client, original, foreign)
        result['modes']['public'] = run_mode(case, client, 'public')
        public = result['modes']['public']
        reset_at = time.monotonic()
        result['reset'] = {'status': 'started', 'after_public': public['status']}
        if public['timed_out'] or not public['test_processes_drained']:
            raise RuntimeError('A first-mode test process is still active or timed out')
        if not public['ok'] and not public['process_group_drained']:
            raise RuntimeError('The failed first-mode session still has active processes')
        restore_disabled(original)
        result['reset']['fixture_outage_removed'] = remove_fixture_outage()
        reset = baseline(ROOT / 'reset', client, original, foreign, require_reset=True)
        if any(reset[key] != initial[key] for key in ('socks_port', 'required')) or \
                reset['socks_owner']['core'] != initial['socks_owner']['core']:
            raise RuntimeError('The native client core, capabilities or SOCKS port changed')
        result['reset'].update(status='verified', evidence='client-pair/reset/verified.json',
                               seconds=round(time.monotonic() - reset_at, 3))
        result['modes']['web'] = run_mode(case, client, 'web')
        result['ok'] = all(result['modes'][mode]['ok'] for mode in MODES)
    except Exception:
        result['error'] = traceback.format_exc()
        print(result['error'], flush=True)
        if result['reset']['status'] == 'started':
            result['reset'].update(status='failed', seconds=round(time.monotonic() - reset_at, 3))
        for view in result['modes'].values():
            if view['status'] == 'needs-fresh':
                view['reason'] = result['error'].splitlines()[-1]
    finally:
        write_json(OUT / 'native-client-pair-result.json', result)
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    if sys.argv[1:] == ['--fixture-dns']:
        assert Path('/.proxy-guard-test-root').is_file() and Path('/etc/pgvm-fixture').is_file()
        probes = [(host, tcp) for host in ('10.77.0.1', 'fd77:88::1') for tcp in (False, True)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = pool.map(lambda item: dns_query(*item), probes)
            print(json.dumps({f'{host}/{("tcp" if tcp else "udp")}': result
                              for (host, tcp), result in zip(probes, results)}))
    else:
        raise SystemExit(main(*sys.argv[1:]))
