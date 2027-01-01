#!/usr/bin/env python3
"""An older main heartbeat mirror versus the native official and service gates."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import sys
import time
import traceback

from native_heartbeat_api import run, state
from native_schedule_traffic import PERSISTENT, endpoint, receive

OUT = Path('/mnt/pg-evidence')
RUNTIME = Path('/var/run/proxy-guard')
BOOT = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
GATES = ('healthy_ifaces', 'service_ifaces', 'heartbeat_ifaces')
TRACE = OUT / 'fast-heartbeat-snapshot.jsonl'
CHECKS = []


def up():
    return float(Path('/proc/uptime').read_text().split()[0])


def sample(name):
    try:
        return json.loads((RUNTIME / name).read_text())
    except FileNotFoundError:
        return {}


def capture(event, **details):
    row = {'event': event, 'up': up(), **details}
    with TRACE.open('a') as log:
        log.write(json.dumps(row) + '\n')
    return row


def good(condition, description):
    assert condition, description
    CHECKS.append(description)
    print('PASS', description, flush=True)


def wait(predicate, seconds, description):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(.16)
    capture('wait_timeout', description=description, main=sample('status.json'),
            heartbeat=sample('heartbeat.json'), fast=sample('fast.json'))
    raise AssertionError(description)


def apply(values):
    def rpc(object_name, method, params):
        reply = run('ubus', '-S', 'call', object_name, method, json.dumps(params))
        if object_name == 'uci' and method == 'set' and not reply.strip():
            return {}
        return json.loads(reply)

    sid = rpc('session', 'login', {'username': 'root', 'password': ''})['ubus_rpc_session']
    auth = {'ubus_rpc_session': sid}
    rpc('uci', 'set', {**auth, 'config': 'proxy_guard', 'section': 'main', 'values': values})
    reply = rpc('proxy_guard', 'apply', {**auth, 'confirm_flow': True})
    assert reply.get('ok') and reply.get('confirmation_required'), reply
    original = reply['transaction']

    def confirm():
        info = rpc('proxy_guard', 'setup_info', auth)
        current = info.get('transaction') or {}
        if current.get('phase') != 'confirming' or current.get('id') != original['id']:
            return False
        result = rpc('proxy_guard', 'setup_confirm',
                     {**auth, 'id': original['id'], 'token': original['token']})
        if result.get('ok'):
            return result
        assert 'setup_transaction_busy' in str(result), result
        return False

    wait(confirm, 90, 'native configuration trial completed and was explicitly confirmed')
    capture('native_apply_confirmed', transaction=original['id'], values=values)

def process_id(pid):
    path = Path(f'/proc/{pid}/stat')
    return path.read_text().rsplit(') ', 1)[1].split()[19]


def pause(stack, name):
    pid_path = RUNTIME / (name + '.pid')
    pid = int(pid_path.read_text())
    proc = Path(f'/proc/{pid}')
    expected = b'/usr/libexec/proxy-guard-core\0' + name.encode() + b'\0'
    assert (proc / 'cmdline').read_bytes() == expected
    initial_id = process_id(pid)
    # Isolate late publication from actual engine death. A SIGSTOP now
    # intentionally invalidates both permits (see native_engine_fault.py).
    # Hold the very same role lock as a slow concurrent operation.
    filename = {'daemon':'proxy-guard.lock','heartbeat_watch':'proxy-guard-heartbeat.lock'}[name]
    handle = stack.enter_context((Path('/var/lock') / filename).open('a'))

    def acquire():
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True

    wait(acquire, 32, f'{name} existing operation finished')
    assert process_id(pid) == initial_id and (proc / 'cmdline').read_bytes() == expected
    capture('scheduler_paused', worker=name, pid=pid, proc_start=initial_id, role_lock=filename)
    return handle


def wire_peer(batch=False):
    def send(label):
        nonce = secrets.token_hex(16).encode()
        row = {'label': label, 'nonce': nonce.decode(), 'start': up(), 'ok': False}
        try:
            with endpoint(label) as sock:
                row['source'] = sock.getsockname()[0]
                sock.sendall(nonce)
                row['ok'], _, row['unrelated_replies'], row['error'] = receive(sock, nonce, b'')
        except OSError as error:
            row['error'] = repr(error)
        row['end'] = up()
        return row

    with ThreadPoolExecutor(max_workers=4) as pool:
        if not batch:
            print(json.dumps(list(pool.map(send, PERSISTENT))))
            return
        print('READY', flush=True)
        for line in sys.stdin:
            if line.strip() == 'send':
                print(json.dumps(list(pool.map(send, PERSISTENT))), flush=True)


def prepared_sender(stack):
    peer = subprocess.Popen(['ip', 'netns', 'exec', 'pglan', sys.executable, '-B', __file__, 'wire-batch'],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def finish():
        peer.stdin.close()
        try:
            peer.wait(timeout=5)
        except subprocess.TimeoutExpired:
            peer.kill()
            peer.wait()
        peer.stdout.close()

    def read_line():
        assert select.select([peer.stdout], [], [], 12)[0], 'private data sender did not reply'
        return peer.stdout.readline()

    def send():
        peer.stdin.write('send\n')
        peer.stdin.flush()
        return json.loads(read_line())

    stack.callback(finish)
    assert read_line().strip() == 'READY', 'private data sender did not start'
    return send


def wire(label, expected, send=None, deadline=None):
    if send is None:
        result = run('ip', 'netns', 'exec', 'pglan', sys.executable, '-B', __file__, 'wire')
        rows = json.loads(result)
    else:
        rows = send()
    capture('wire', label=label, rows=rows, proof_deadline=deadline)
    if deadline is not None:
        good(max(item['end'] for item in rows) < deadline,
             'all data samples ended before the verified primary and official gate deadlines')
    good({item['label'] for item in rows} == set(PERSISTENT)
         and all(item['ok'] is expected for item in rows),
         f'{label}: IPv4 and IPv6 TCP/UDP echo {4 if expected else 0}/4')
    return rows


def table(label, namespace=()):
    name = 'pg_fast_snapshot_fault' if namespace else 'proxy_guard'
    result = json.loads(run(*namespace, 'nft', '-j', 'list', 'table', 'inet', name))
    capture('nft', label=label, table=result)
    return result['nftables']


def live(rows, name):
    item = next(row['set'] for row in rows if row.get('set', {}).get('name') == name)
    for entry in item.get('elem', []):
        value = entry.get('elem', entry) if isinstance(entry, dict) else {}
        if value.get('val') == 'br-lan' and value.get('expires', -1) >= 0:
            return True
    return False


def gate_deadline(rows, name, observed_at):
    gate = next(item['set'] for item in rows if item.get('set', {}).get('name') == name)
    for entry in gate.get('elem', []):
        value = entry.get('elem', entry) if isinstance(entry, dict) else {}
        if value.get('val') == 'br-lan' and isinstance(value.get('expires'), (int, float)):
            return observed_at + value['expires']
    return observed_at


def committed(heartbeat, outcomes=('applied',)):
    written = heartbeat.get('lease_write') or {}
    return (heartbeat.get('last_ok') is True and heartbeat.get('allowed') is True
            and heartbeat.get('curl_code') == 0 and heartbeat.get('http_code') == 200
            and written.get('result') in outcomes and written.get('revocation') is False
            and heartbeat.get('pending') != 'revoke' and heartbeat.get('reset_health') is not True
            and written.get('checked_uptime', 0) >= heartbeat.get('checked_uptime', float('inf'))
            and heartbeat.get('success_deadline') == written.get('expires_uptime')
            and isinstance(heartbeat.get('gate_expires_uptime'), (float, int))
            and heartbeat['gate_expires_uptime'] == written.get('gate_expires_uptime'))


def anchor(outcomes=('applied',), needs_primary_overlap=False):
    main = sample('status.json')
    heartbeat = sample('heartbeat.json')
    previous = main.get('heartbeat') or {}
    fast = sample('fast.json')
    checked = previous.get('checked_uptime', 0)
    cutoff = previous.get('expires_uptime', 0)
    fresh_until = main.get('updated_uptime', 0) + main.get('fast_config', {}).get('probe_freshness', 0)
    if (main.get('phase') == 'healthy' and main.get('last_probe_ok') is True
            and previous.get('allowed') is True and cutoff - up() >= 13 and fresh_until > cutoff + 8
            and fast.get('phase') == 'sensitive' and fast.get('holding') is False
            and committed(heartbeat, outcomes) and checked == heartbeat.get('checked_uptime')
            and cutoff == heartbeat.get('success_deadline')
            and heartbeat['gate_expires_uptime'] > up() + 12):
        if needs_primary_overlap:
            checked_at = up()
            rows = json.loads(run('nft', '-j', 'list', 'set', 'inet', 'proxy_guard', 'healthy_ifaces'))['nftables']
            if gate_deadline(rows, 'healthy_ifaces', checked_at) < cutoff + 7:
                return None
        return main, heartbeat, fast


def protect_sources():
    return {'enabled': '1', 'mode': 'guard', 'check_mode': 'public', 'proxy_client': 'passwall',
            'client_auto_ports': '1', 'passwall_watch': '1', 'passwall_log_watch': '0',
            'boot_guard': '1', 'startup_grace': '0', 'fast_wait_enabled': '1', 'fast_wait_seconds': '15',
            'fast_stable_enabled': '1', 'fast_stable_seconds': '160', 'exit_check': '1',
            'exit_provider': 'public', 'expected_exit4': '9.9.9.9', 'public_hb_interval': '9',
            'public_hb_sensitive_interval': '5', 'public_hb_timeout': '5', 'public_hb_fail': '2',
            'public_hb_recover': '1', 'interval': '5', 'timeout': '3', 'fail_threshold': '1',
            'recover_threshold': '1', 'self_heal': '0', 'udp_check': '0', 'api_enabled': '0',
            'schedule_enabled': '0', 'interfaces': ['br-lan'], 'sources4': ['10.77.0.2/32'],
            'sources6': ['fd77:88::2/128'], 'ipv6_protect': '1',
            'local4': ['10.77.0.0/24'], 'local6': ['fd77:88::/64']}


def ensure_private():
    assert os.geteuid() == 0 and OUT.is_mount()
    assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
    names = {line.split()[0] for line in run('ip', 'netns', 'list').splitlines()}
    assert names == {'pgwan', 'pglan'}, names
    networks = {}
    for family, gateway in (('-4', '10.88.0.2'), ('-6', 'fd88::2')):
        rows = run('ip', family, 'route', 'show', 'default').splitlines()
        assert all(line.split()[:5] == ['default', 'via', gateway, 'dev', 'pgwan0'] for line in rows), rows
        networks[family] = rows
    capture('isolated_topology', routes=networks, namespaces=sorted(names), boot=BOOT)


def contents_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_payload():
    expected = json.loads(Path('/mnt/pg-test/runtime-manifest.json').read_text())['files']
    mismatches = [name for name, digest in expected.items() if contents_hash(Path(name)) != digest]
    assert expected and not mismatches, mismatches
    return len(expected)


def live_state():
    current = state()
    fast = current.get('fast_watch') or {}
    return current.get('enforcement') == 'allowing' and fast.get('phase') == 'sensitive'


def episode(fast):
    return (fast.get('generation'), fast.get('trip'), fast.get('stable_since'),
            (fast.get('episode') or {}).get('id'), (fast.get('episode') or {}).get('resets'))


def confirm_new_proof(old, old_fast, current):
    return (all(current.get(key) == old.get(key)
                for key in ('stamp', 'raw_stamp', 'boot', 'generation', 'policy_epoch',
                            'policy_instance', 'fast_trip', 'fast_generation', 'revoked_at'))
            and current['boot'] == BOOT and current['fast_trip'] == old_fast['trip']
            and current['fast_generation'] == old_fast['generation'])


def fault(stack, old, cutoff):
    namespace = ('ip', 'netns', 'exec', 'pgwan')
    start = up()
    rules = (
        'add table inet pg_fast_snapshot_fault\n'
        'add chain inet pg_fast_snapshot_fault input { type filter hook input priority -130; policy accept; }\n'
        'add rule inet pg_fast_snapshot_fault input ip daddr 9.9.9.9 tcp dport 443 counter reject with tcp reset\n'
    )
    subprocess.run([*namespace, 'nft', '-f', '-'], input=rules, text=True, timeout=15, check=True)
    stack.callback(run, *namespace, 'nft', 'delete', 'table', 'inet', 'pg_fast_snapshot_fault')
    capture('rst_enabled', start=start)

    def revoked():
        current = sample('heartbeat.json')
        if (current.get('started_uptime', 0) >= start and current.get('last_ok') is False
                and current.get('curl_code') not in (None, 0, 28) and current.get('allowed') is False
                and current.get('revoked_at', 0) > old['checked_uptime']
                and (current.get('lease_write') or {}).get('result') == 'revoked'):
            return current

    current = wait(revoked, 24, 'real official SOCKS/TLS failure with committed revocation')
    capture('revoked_heartbeat', heartbeat=current)
    good(current['lease_write']['checked_uptime'] < cutoff, 'real revocation landed before the old main mirror expired')
    rows = table('isolated HTTPS reset count', namespace)
    good(any(expr.get('counter', {}).get('packets', 0) > 0
             for row in rows for expr in row.get('rule', {}).get('expr', [])),
         'isolated TCP reset was exercised by actual official traffic')


def execute(mode, expected):
    ensure_private()
    files = verify_payload()
    apply(protect_sources())
    wait(live_state, 150, 'real PassWall/Xray official baseline reached sensitive allowing')
    main_path = RUNTIME / 'status.json'
    with ExitStack() as stack, ExitStack() as before_lock:
        send = prepared_sender(stack)
        wire('before the injected publication delay', True, send)
        outcomes = ('applied', 'covered') if mode == 'busy' else ('applied',)
        if mode == 'busy':
            def freshly_committed():
                latest = sample('heartbeat.json')
                return committed(latest, outcomes) and latest['gate_expires_uptime'] > up() + 17

            wait(freshly_committed, 55, 'actual old official gate has enough lifetime for the lock test')
            # Make the primary mirror catch up on its own before holding it.
            # Restore the official scheduler only after acquiring fw4 below.
            pause(before_lock, 'heartbeat_watch')
        for attempt in range(3):
            wait(lambda: anchor(outcomes, mode == 'continuity'), 85,
                 'usable main mirror and independent primary gate covering the proof boundary')
            with ExitStack() as candidate:
                main_lock = pause(candidate, 'daemon')
                selected = anchor(outcomes, mode == 'continuity')
                if selected:
                    stack.enter_context(candidate.pop_all())
                    break
            capture('anchor_reselected_before_fault', attempt=attempt + 1)
        assert selected, 'the draining main child replaced each selected mirror'
        main, old, old_fast = selected
        old_digest = contents_hash(main_path)
        cutoff = main['heartbeat']['expires_uptime']
        freshness = main['updated_uptime'] + main['fast_config']['probe_freshness']
        capture('frozen_main', sha256=old_digest, main=main, heartbeat=old, fast=old_fast)
        gates = table('old committed elements')
        good(all(live(gates, name) for name in GATES), 'real pre-fault snapshot has all three firewall gates')

        if mode == 'continuity':
            def qualifies(latest, outcomes):
                return (committed(latest, outcomes) and latest['checked_uptime'] > old['checked_uptime']
                        and latest['lease_write']['checked_uptime'] <= cutoff
                        and latest['gate_expires_uptime'] > cutoff + 7
                        and confirm_new_proof(old, old_fast, latest))

            def renewed():
                latest = sample('heartbeat.json')
                return latest if qualifies(latest, ('applied',)) else None

            newer = wait(renewed, max(.1, cutoff - up()), 'actual newer official gate applied before the main mirror expires')
            capture('newer_committed_probe', heartbeat=newer)
            # No later rollovers after the tested boundary. An already-running
            # observation may finish before this pause drains; it has to be an
            # equally valid earlier receipt on the same live policy and incident.
            pause(stack, 'heartbeat_watch')
            current = sample('heartbeat.json')
            capture('frozen_successor', heartbeat=current)
            good(qualifies(current, ('applied', 'covered')),
                 'last official proof before the boundary retains boot, policy, configuration and fast incident identity')
        elif mode == 'busy':
            with open('/var/run/fw4.lock', 'a') as lock:
                def acquire():
                    try:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        return False
                    return True

                wait(acquire, 5, 'fixture obtained the real private fw4 lock')
                capture('private_fw4_lock_taken')
                before_lock.close()
                capture('official_scheduler_resumed_under_fw4')

                def pending():
                    latest = sample('heartbeat.json')
                    if (latest.get('checked_uptime', 0) > old['checked_uptime']
                            and latest.get('last_ok') is True and latest.get('pending') == 'grant'
                            and (latest.get('lease_write') or {}).get('result') == 'busy'):
                        return latest

                current = wait(pending, 22, 'real good official result could not be submitted under fw4 lock')
                capture('busy_heartbeat', heartbeat=current)
                pause(stack, 'heartbeat_watch')
                fcntl.flock(lock, fcntl.LOCK_UN)
                capture('private_fw4_lock_released')
            current = sample('heartbeat.json')
            good(current.get('pending') == 'grant' and current.get('last_ok') is True
                 and (current.get('lease_write') or {}).get('result') == 'busy',
                 'a newer real official response is still uncommitted once firewall access resumes')
        elif mode == 'revoked':
            fault(stack, old, cutoff)
        else:
            pause(stack, 'heartbeat_watch')

        if mode == 'policy':
            assert sample('heartbeat.json').get('raw_stamp') == old['raw_stamp']
            before = sample('firewall.json')
            capture('policy_before', policy=before)
            # An explicit apply uses the same main lock. Only the independent
            # heartbeat publisher stays paused across this configuration edit.
            main_lock.close()
            apply({'sources4': ['10.77.0.0/24']})
            after = sample('firewall.json')
            capture('policy_after', policy=after, old_heartbeat=old, current=sample('heartbeat.json'))
            good(before.get('stamp') and after.get('stamp') != before['stamp']
                 and after.get('epoch') != before.get('epoch'),
                 'native scope apply replaces the policy identity while the old heartbeat publisher is suspended')
        elif mode != 'revoked':
            if mode == 'missing':
                current = sample('heartbeat.json')
                cutoff = max(cutoff, current.get('gate_expires_uptime', 0))
            wait(lambda: up() >= cutoff + 2.2, max(.1, cutoff + 5 - up()), 'original permit and fast polling pass the measured cutoff')
            good(up() < freshness and contents_hash(main_path) == old_digest,
                 'main snapshot is byte-identical and inside its own worker freshness limit')

        after_fast = sample('fast.json')
        current = sample('heartbeat.json')
        capture('after_boundary', cutoff=cutoff, freshness=freshness, heartbeat=current,
                fast=after_fast, main_sha256=contents_hash(main_path))
        gates_checked_at = up()
        gates = table('gates after the boundary')
        if mode == 'continuity':
            deadline = min(current['gate_expires_uptime'], gate_deadline(gates, 'healthy_ifaces', gates_checked_at))
            good(up() < deadline and live(gates, 'heartbeat_ifaces') and live(gates, 'healthy_ifaces'),
                 'new official and main private kernel allowances are still actually present')
            retained = expected == 'retained'
            if retained:
                good(after_fast.get('holding') is False and episode(after_fast) == episode(old_fast)
                     and live(gates, 'service_ifaces'), 'fast keeps the same sensitive observation and service gate')
            else:
                good(after_fast.get('holding') is True and after_fast.get('probe_after') == cutoff
                     and not live(gates, 'service_ifaces'),
                     'old fast watcher closes the service gate on only the stale embedded expiry')
            wire('after the old main mirror expires', retained, send, deadline)
        else:
            good(not live(gates, 'heartbeat_ifaces'), 'no current protected interface has an official kernel permit')
            if mode in ('missing', 'busy'):
                good(after_fast.get('holding') is True and not live(gates, 'service_ifaces'),
                     'absence of a real official replacement leaves the service gate closed')
            wire('after native ' + mode, False, send)
        capture('after_wire', fast=sample('fast.json'), heartbeat=sample('heartbeat.json'))
    good(verify_payload() == files, f'all {files} installed production files match their package before and after')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('continuity', 'missing', 'busy', 'revoked', 'policy'))
    parser.add_argument('--expect', choices=('blocked', 'retained'), default='blocked')
    args = parser.parse_args()
    assert args.mode == 'continuity' or args.expect == 'blocked'
    result = {'ok': False, 'mode': args.mode, 'expected': args.expect, 'boot': BOOT, 'checks': CHECKS}
    try:
        execute(args.mode, args.expect)
        result['ok'] = True
    except Exception:
        result['error'] = traceback.format_exc()
        print(result['error'], flush=True)
    finally:
        for name in ('status.json', 'fast.json', 'heartbeat.json', 'fast-events.jsonl',
                     'heartbeat-events.jsonl', 'firewall.json', 'control-generation'):
            try:
                (OUT / ('fast-snapshot-final-' + name)).write_bytes((RUNTIME / name).read_bytes())
            except FileNotFoundError:
                pass
        (OUT / 'fast-heartbeat-snapshot.json').write_text(json.dumps(result, indent=2) + '\n')
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    if sys.argv[1:] in (['wire'], ['wire-batch']):
        wire_peer(batch=sys.argv[1] == 'wire-batch')
    else:
        raise SystemExit(main())
