#!/usr/bin/env python3
"""Exercise emergency off, fw4 reload, and uninstall from active protection."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import json
import os
import secrets
import select
import shutil
import socket
import subprocess
import sys
import time

from native_heartbeat_api import confirm_change, run, state, uci, wait
from native_schedule_traffic import PERSISTENT, REPLY_TIMEOUT, SOURCE, data_plane, endpoint, receive

assert Path('/etc/pgvm-fixture').is_file() and Path('/.proxy-guard-test-root').is_file()
OUT = Path('/mnt/pg-evidence')
assert OUT.is_mount()
PERSISTENT_INCLUDE = Path('/etc/proxy-guard/fw4-guard.nft')
CHECKS = []


def good(value, label):
    assert value, label
    CHECKS.append(label)
    print('PASS ' + label, flush=True)


def snapshot():
    return {p.name: sha256(p.read_bytes()).hexdigest() for p in Path('/etc/config').iterdir()
            if p.is_file() and p.name not in ('proxy_guard', 'luci')}


def tables():
    return [entry['table']['name'] for entry in json.loads(run('nft', '-j', 'list', 'tables'))['nftables']
            if entry.get('table')]


def owned():
    return set(tables()) & {'proxy_guard', 'proxy_guard_update'}


def tcp_info(connection):
    values = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
    # The first 104 bytes of Linux struct tcp_info include the retransmit timer.
    def word(offset):
        return int.from_bytes(values[offset:offset + 4], sys.byteorder)

    return {'state': values[0], 'retransmits': values[2], 'backoff': values[4],
            'rto_us': word(8), 'unacked': word(24), 'total_retrans': word(100)}


def wire_worker():
    sockets = {}
    buffers = {}

    def exchange(label, existing):
        started = time.monotonic()
        conn = sockets.get(label) if existing else None
        delivered, error, local = False, None, None
        stats_before, stats_after = None, None
        nonce = secrets.token_hex(16).encode()
        try:
            if conn is None:
                conn = endpoint(label)
            if existing:
                sockets[label] = conn
            local = conn.getsockname()[:2]
            if existing and label.endswith('-tcp'):
                stats_before = tcp_info(conn)
            conn.settimeout(REPLY_TIMEOUT)
            conn.sendall(nonce)
            delivered, buffer, _, error = receive(conn, nonce, buffers.get(label, b'') if existing else b'')
            if existing:
                buffers[label] = buffer
        except OSError as exc:
            error = repr(exc)
        finally:
            if stats_before is not None:
                stats_after = tcp_info(conn)
            if not existing and conn is not None:
                conn.close()
        return {'flow': label, 'kind': 'existing' if existing else 'new',
                'start': started, 'finish': time.monotonic(), 'source': local,
                'received': delivered, 'error': error,
                'tcp_before': stats_before, 'tcp_after': stats_after}

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            for command in sys.stdin:
                jobs = [pool.submit(exchange, label, existing)
                        for label in PERSISTENT for existing in (True, False)]
                print(json.dumps({'label': command.strip(), 'flows': [job.result() for job in jobs]}), flush=True)
    finally:
        for conn in sockets.values():
            conn.close()


def sample_wire(probe, label, allow):
    before = data_plane(label + '-before', allow)
    probe.stdin.write(label + '\n')
    probe.stdin.flush()
    assert select.select([probe.stdout], [], [], 18)[0], (label, 'wire worker timed out')
    sample = json.loads(probe.stdout.readline())
    sample.update(expected=allow, before=before, after=data_plane(label + '-after', allow))
    with (OUT / 'uninstall-wire.jsonl').open('a') as output:
        output.write(json.dumps(sample) + '\n')
    assert sample['label'] == label
    expected = {(name, kind) for name in PERSISTENT for kind in ('existing', 'new')}
    assert {(row['flow'], row['kind']) for row in sample['flows']} == expected
    for row in sample['flows']:
        if allow or row['kind'] == 'existing':
            assert row['source'] and row['source'][0] == SOURCE[row['flow'].split('-')[0]], row
    return sample


def verify_wire(probe, label, allow):
    if probe is None:
        return
    sample = sample_wire(probe, label, allow)
    good(all(row['received'] is allow for row in sample['flows']),
         f'{label}: real existing and new IPv4/IPv6 TCP/UDP echo expected {allow}')
    if not allow:
        before_packets = sum(rule['packets'] for rule in sample['before']['counters'])
        after_packets = sum(rule['packets'] for rule in sample['after']['counters'])
        good(after_packets > before_packets, f'{label}: protection drop counters advance during blocked traffic')


def verify_restored_wire(probe, label):
    if probe is None:
        return
    released = time.monotonic()
    sample = sample_wire(probe, label, True)
    existing_tcp = {row['flow']: row for row in sample['flows']
                    if row['kind'] == 'existing' and row['flow'].endswith('-tcp')}
    assert len(existing_tcp) == 2
    immediately_usable = [row for row in sample['flows'] if row not in existing_tcp.values()]
    good(all(row['received'] for row in immediately_usable),
         f'{label}: IPv4/IPv6 TCP/UDP new connections and existing UDP respond immediately')

    pending = {name for name, row in existing_tcp.items() if not row['received']}
    if pending:
        timers = [existing_tcp[name]['tcp_after'] for name in pending]
        good(all(item['state'] == 1 and item['unacked'] > 0 and item['backoff'] > 0 for item in timers),
             f'{label}: existing TCP without an immediate reply has outstanding data and an active retransmit backoff')
        deadline = time.monotonic() + min(125, max(item['rto_us'] for item in timers) / 1000000 + 5)
        attempt = 1
        while pending and time.monotonic() < deadline:
            time.sleep(.5)
            retry = sample_wire(probe, f'{label}-retry-{attempt}', True)
            for row in retry['flows']:
                if row['kind'] == 'existing' and row['flow'] in pending:
                    assert row['source'] == existing_tcp[row['flow']]['source'], row
                    if row['received']:
                        pending.remove(row['flow'])
            attempt += 1
    good(not pending, f'{label}: original IPv4/IPv6 TCP sockets replied within '
                      f'{time.monotonic() - released:.2f}s')


def check_blocked(probe, label):
    def matches():
        current = state()
        if current.get('enforcement') != 'blocked':
            return False
        if probe is not None:
            exit_check = current.get('exit_check', {})
            if exit_check.get('outcome') != 'mismatch' or exit_check.get('observed') != '9.9.9.9':
                return False
        return current

    current = wait(matches, 70)
    if probe is not None:
        (OUT / f'uninstall-{label}-status.json').write_text(json.dumps(current, indent=2) + '\n')


def run_case(probe=None):
    for key in ('flow_offloading', 'flow_offloading_hw'):
        run('uci', 'set', f'firewall.@defaults[0].{key}=0')
    run('uci', 'commit', 'firewall')
    run('/etc/init.d/firewall', 'reload')
    before = snapshot()
    settings = {'enabled': '1', 'mode': 'guard', 'check_mode': 'public', 'setup_complete': '1',
                'startup_grace': '0', 'interfaces': 'br-lan', 'sources4': '10.77.0.0/24',
                'sources6': 'fd77:88::/64', 'local4': '10.77.0.0/24', 'local6': 'fd77:88::/64',
                'passwall_watch': '0', 'self_heal': '0', 'exit_check': '0'}
    if probe is not None:
        settings.update(proxy_client='passwall', client_auto_ports='1', boot_guard='0',
                        public_hb_timeout='4', public_hb_recover='1',
                        exit_check='1', expected_exit4='9.9.9.10', udp_check='0')
        verify_wire(probe, 'unprotected-baseline', True)
    uci(settings)
    confirm_change()
    check_blocked(probe, 'first-block')
    good(PERSISTENT_INCLUDE.is_file() and owned() == {'proxy_guard'},
         'native guard has persistent and live blocking rules')
    verify_wire(probe, 'first-block', False)

    uci({'enabled': '0'})
    wait(lambda: state().get('enforcement') == 'off', 45)
    good(not PERSISTENT_INCLUDE.exists() and not owned(), 'emergency off removes plugin-owned persistent and live rules')
    verify_restored_wire(probe, 'emergency-off')
    run('/etc/init.d/firewall', 'reload')
    good(not owned(), 'explicit reload never recreates a disabled rule set')
    verify_wire(probe, 'reload-disabled', True)

    uci(settings)
    confirm_change()
    check_blocked(probe, 'uninstall-block')
    good(PERSISTENT_INCLUDE.is_file() and owned() == {'proxy_guard'},
         'second confirmed apply creates protected state for uninstall')
    verify_wire(probe, 'uninstall-block', False)
    argv = ['apk', '--no-network', 'del'] if shutil.which('apk') else ['opkg', 'remove']
    result = run(*argv, 'luci-app-proxy-guard')
    (OUT / 'uninstall-package.log').write_text(result)
    verify_restored_wire(probe, 'after-uninstall')
    run('/etc/init.d/firewall', 'reload')
    good(not owned() and not PERSISTENT_INCLUDE.exists(),
         'native uninstall removes the active table and prevents reload from restoring it')
    verify_wire(probe, 'reload-uninstalled', True)
    good('fw4' in tables() and snapshot() == before, 'package action preserves firewall, network, proxy and DNS settings')


def main():
    if os.getenv('PG_TEST_UNINSTALL_WIRE') != '1':
        run_case()
        return
    assert os.getenv('PG_APP') == 'passwall' and Path('/var/run/netns/pglan').exists()
    with (OUT / 'uninstall-wire.stderr').open('w') as stderr:
        probe = subprocess.Popen(['ip', 'netns', 'exec', 'pglan', 'python3', '-B', '-u', __file__, 'wire'],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, text=True)
        try:
            run_case(probe)
        finally:
            try:
                probe.stdin.close()
                probe.wait(timeout=8)
            except subprocess.TimeoutExpired:
                probe.kill()
                probe.wait(timeout=8)
            finally:
                probe.stdout.close()


if __name__ == '__main__':
    if sys.argv[1:] == ['wire']:
        wire_worker()
    else:
        try:
            main()
            (OUT / 'active-uninstall.json').write_text(json.dumps({'ok': True, 'checks': CHECKS}, indent=2))
        except BaseException as exc:
            (OUT / 'active-uninstall.json').write_text(
                json.dumps({'ok': False, 'checks': CHECKS, 'error': repr(exc)}, indent=2))
            raise
