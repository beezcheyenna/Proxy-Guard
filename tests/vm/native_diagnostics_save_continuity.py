#!/usr/bin/env python3
"""Observe native diagnostic saves and one genuine official timeout in a private VM."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import argparse
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import json
from pathlib import Path
import select
import subprocess
import sys
import threading
import time
import traceback

import native_fast_heartbeat_snapshot as native

OUT = native.OUT
RUNTIME = native.RUNTIME
TRACE = OUT / 'diagnostic-save-timeline.jsonl'
CONFIG = Path('/etc/config/proxy_guard')
SCHEDULER = OUT / 'diagnostic-save-scheduler.jsonl'
NS = ('ip', 'netns', 'exec', 'pgwan')
TABLE = 'pg_diagnostic_one_timeout'
RESULT = {'ok': False, 'checks': [], 'boot': native.BOOT}
TRACE_LOCK = threading.Lock()


def emit(stage, **values):
    row = {'stage': stage, 'up': native.up(), **values}
    with TRACE_LOCK, TRACE.open('a') as log:
        log.write(json.dumps(row) + '\n')
    return row


def good(ok, description):
    assert ok, description
    RESULT['checks'].append(description)
    print('PASS', description, flush=True)


def current():
    return {name: native.sample(name + '.json')
            for name in ('status', 'heartbeat', 'heartbeat-progress', 'firewall')}


def observe(label):
    raw = current()
    control = RUNTIME / 'control-generation'
    return emit(label, **raw, config_sha256=hashlib.sha256(CONFIG.read_bytes()).hexdigest(),
                control=control.read_text().strip() if control.is_file() else 'initial')


def rpc(object_name, method, params):
    text = native.run('ubus', '-S', 'call', object_name, method, json.dumps(params))
    if object_name == 'uci' and method == 'set' and not text.strip():
        return {}
    return json.loads(text)


def stage(values):
    sid = rpc('session', 'login', {'username': 'root', 'password': ''})['ubus_rpc_session']
    auth = {'ubus_rpc_session': sid}
    rpc('uci', 'set', {**auth, 'config': 'proxy_guard', 'section': 'main', 'values': values})
    return auth


def begin(auth, label):
    started = native.up()
    response = rpc('proxy_guard', 'apply', {**auth, 'confirm_flow': True})
    good(response.get('ok') and response.get('confirmation_required'),
         label + ' opens a native confirmation transaction')
    transaction = response['transaction']
    emit(label + '_applied', started=started, transaction=transaction['id'])
    return transaction


def confirm(auth, transaction, label):
    def finishing():
        current = rpc('proxy_guard', 'setup_info', auth).get('transaction') or {}
        if current.get('phase') != 'confirming' or current.get('id') != transaction['id']:
            return False
        result = rpc('proxy_guard', 'setup_confirm',
                     {**auth, 'id': transaction['id'], 'token': transaction['token']})
        if result.get('ok'):
            return result
        assert 'setup_transaction_busy' in str(result), result
        return False

    native.wait(finishing, 85, label + ' receives the matching native confirmation')
    emit(label + '_confirmed', transaction=transaction['id'])


def gates(label):
    begin = native.up()
    packet_rules = json.loads(native.run('nft', '-j', 'list', 'table', 'inet', 'proxy_guard'))
    capture = emit(label, nfts=packet_rules, started=begin)
    return capture, packet_rules['nftables']


def identity(policy):
    return tuple(policy.get(key) for key in ('stamp', 'epoch', 'instance'))


def record_wire(label, values, before=None):
    assert {row['label'] for row in values} == set(native.PERSISTENT)
    emit(label, wire=values)
    if before is not None:
        good(max(row['end'] for row in values) < before,
             label + ' finishes inside the original kernel permit lifetime')
    return sum(row['ok'] for row in values)


def probe(label, before=None):
    peer = Path(__file__).with_name('native_fast_heartbeat_snapshot.py')
    values = json.loads(native.run('ip', 'netns', 'exec', 'pglan', sys.executable, '-B', str(peer), 'wire'))
    return record_wire(label, values, before)


def ready_line(process):
    ready = select.select([process.stdout], [], [], 18)[0]
    assert ready, 'private prepared LAN peer did not respond'
    line = process.stdout.readline()
    assert line, 'private prepared LAN peer exited'
    return line


@contextmanager
def prepared_wire():
    args = ['ip', 'netns', 'exec', 'pglan', sys.executable, '-B', '-u', __file__, '--wire-peer']
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
        try:
            assert ready_line(process).strip() == 'READY'

            def send(label, before=None):
                process.stdin.write('probe\n')
                process.stdin.flush()
                return record_wire(label, json.loads(ready_line(process)), before)

            yield send
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


@contextmanager
def sample_window(label):
    stopped = threading.Event()

    def poll():
        fingerprint = None
        while not stopped.is_set():
            raw = current()
            status = raw['status']
            hb = raw['heartbeat']
            progress = raw['heartbeat-progress']
            commit = hb.get('lease_write') or {}
            phases = (status.get('updated_uptime'), status.get('phase'), hb.get('raw_stamp'),
                      hb.get('checked_uptime'), hb.get('allowed'), hb.get('pending'),
                      commit.get('checked_uptime'), commit.get('result'), progress.get('started_uptime'),
                      progress.get('running'), identity(raw['firewall']))
            if phases != fingerprint:
                emit(label + '_poll', **raw)
                fingerprint = phases
            stopped.wait(.20)

    worker = threading.Thread(target=poll, daemon=True)
    worker.start()
    try:
        yield
    finally:
        stopped.set()
        worker.join(5)


def anchor(previous=0, margin=0):
    heartbeat = native.sample('heartbeat.json')
    main = native.sample('status.json')
    if (native.committed(heartbeat) and heartbeat['checked_uptime'] > previous
            and heartbeat.get('successes') == 2 and main.get('phase') == 'healthy'
            and main.get('last_probe_ok') is True
            and heartbeat['gate_expires_uptime'] > native.up() + margin):
        return heartbeat


def fault(stack):
    # One real connection and all of its retransmitted SYNs are discarded in
    # the isolated WAN peer. Later source ports and the echo/DNS services
    # are untouched. The current application probe path stays unchanged.
    rules = (
        f'add table inet {TABLE}\n'
        f'add set inet {TABLE} once_ports {{ type inet_service; flags dynamic,timeout; timeout 20s; size 32; }}\n'
        f'add chain inet {TABLE} input {{ type filter hook input priority -130; policy accept; }}\n'
        f'add rule inet {TABLE} input ip daddr 9.9.9.9 tcp dport 443 tcp sport @once_ports counter drop\n'
        f'add rule inet {TABLE} input ip daddr 9.9.9.9 tcp dport 443 tcp flags & (syn | ack) == syn '
        f'limit rate 1/minute burst 1 packets add @once_ports {{ tcp sport timeout 20s }} counter drop\n'
    )
    subprocess.run([*NS, 'nft', '-f', '-'], input=rules, text=True, timeout=15, check=True)
    stack.callback(native.run, *NS, 'nft', 'delete', 'table', 'inet', TABLE)
    emit('one_connection_fault_installed')


def wait_timeout(previous, resumed):
    raw = native.sample('heartbeat.json')
    if (raw.get('checked_uptime', 0) > previous and raw.get('started_uptime', 0) >= resumed
            and (raw.get('curl_code') == 28 or (raw.get('retry') or {}).get('initial_curl') == 28)):
        write = raw.get('lease_write') or {}
        if raw.get('allowed') is True or (write.get('result') == 'revoked'
                                          and write.get('checked_uptime', 0) >= raw['checked_uptime']):
            return raw


def prove_pending_save():
    # Deterministically replace the incidental overlap only when the first
    # ordinary save did not already cancel a real old-raw submission.
    auth = stage({'diagnostics_ttl': '32'})
    original = native.wait(lambda: anchor(margin=19), 65, 'live applied official permit before the short lock')
    with sample_window('forced_pending'), ExitStack() as paused:
        with open('/var/run/fw4.lock', 'a') as lock:
            def acquire():
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return False
                return True

            native.wait(acquire, 5, 'obtain the real isolated fw4 lock')
            emit('forced_pending_fw4_acquired')

            def queued():
                candidate = native.sample('heartbeat.json')
                if (candidate.get('last_ok') is True and candidate.get('pending') == 'grant'
                        and candidate.get('checked_uptime', 0) > original['checked_uptime']
                        and (candidate.get('lease_write') or {}).get('result') == 'busy'):
                    return candidate

            native.wait(queued, 15, 'a genuine subsequent old-configuration success is busy at submission')
            native.pause(paused, 'heartbeat_watch')
        emit('forced_pending_fw4_released')
        drained = observe('old_pending_before_forced_save')
        old = drained['heartbeat']
        proof = old.get('committed_lease') or {}
        good(old.get('pending') == 'grant' and old.get('last_ok') is True
             and old['checked_uptime'] > proof.get('checked_uptime', float('inf'))
             and (old.get('lease_write') or {}).get('result') == 'busy'
             and not drained['heartbeat-progress'].get('running'),
             'actual older committed evidence and a later uncommitted result are distinct')
        cutoff = min(proof['gate_expires_uptime'], proof['success_deadline'])
        good(native.up() + 6 < cutoff, 'actual old gate has remaining lifetime for the native settings save')
        transaction = begin(auth, 'save_during_real_pending')
        assert native.run('uci', '-q', 'get', 'proxy_guard.main.diagnostics_ttl').strip() == '32'
        inherited = native.state()['heartbeat']
        packet, rules = gates('kernel_before_new_evidence_after_diagnostic_save')
        emit('live_inherited_before_new_evidence', heartbeat=inherited, committed_proof=proof, prior_cutoff=cutoff)
        entries = next(row['set'].get('elem', []) for row in rules
                       if row.get('set', {}).get('name') == 'heartbeat_ifaces')
        actual = next((entry['elem']['expires'] for entry in entries
                      if entry.get('elem', {}).get('val') == 'br-lan'), None)
        good(actual is not None and packet['up'] < cutoff and packet['started'] + actual <= cutoff + 1.5,
             'the real official kernel permit keeps its original deadline after the stale pending result')
        good(inherited.get('allowed') is True and inherited.get('checked_uptime') == proof['checked_uptime']
             and inherited.get('expires_uptime', float('inf')) <= cutoff,
             'the runtime uses the older committed proof while the stale pending result remains uncommitted')
        RESULT.update(pending_save_evidence='controlled_busy', pending_old_proof=proof['checked_uptime'],
                      pending_uncommitted_probe=old['checked_uptime'], pending_original_deadline=cutoff,
                      pending_retained_upper_bound=inherited['expires_uptime'])
    confirm(auth, transaction, 'save_during_real_pending')
    native.wait(lambda: anchor(previous=old['checked_uptime']), 75, 'real new-config proof after the pending-save test')
    good(probe('wire_after_forced_pending_save') == 4,
         'all four data paths remain available after subsequent actual verification')


def test_exit_change(wire, configured=False):
    actual = '9.9.9.9'
    wrong = '9.9.9.10'

    def matched(margin=0):
        current = anchor(margin=margin)
        if current and (current.get('exit_check') or {}).get('outcome') == 'match':
            return current

    def matching_rules(label):
        def enforced():
            current = matched(margin=6)
            if not current:
                return False
            visible = native.state()
            return (visible.get('enforcement') == 'allowing'
                    and (visible.get('permit') or {}).get('verified') is True
                    and (visible.get('exit_check') or {}).get('outcome') == 'match')

        native.wait(enforced, 85, 'real matching observation and verified kernel allows')
        _, table = gates(label)
        good(all(native.live(table, name) for name in ('healthy_ifaces', 'heartbeat_ifaces')),
             'both official and main kernel gates are applied before the healthy wire sample')

    if not configured:
        native.apply({'exit_check': '1', 'expected_exit4': actual})
    matching_rules('rules_before_matching_exit_wire')
    good(wire('wire_exit_match_before_change') == 4, 'the current matching IPv4 has real four-path forwarding')
    auth = stage({'expected_exit4': wrong})
    native.wait(lambda: matched(17), 70, 'old matching evidence is actually applied and still live')
    with sample_window('exit_change'), ExitStack() as paused:
        native.pause(paused, 'heartbeat_watch')
        prior = observe('before_expected_exit_change')
        old_heartbeat = prior['heartbeat']
        cutoff = min(old_heartbeat['gate_expires_uptime'], old_heartbeat['success_deadline'])
        good(not prior['heartbeat-progress'].get('running') and native.committed(old_heartbeat, ('applied', 'covered')),
             'the old matching evidence is complete with no in-flight probe')
        good((old_heartbeat.get('exit_check') or {}).get('observed') == actual,
             'the installed older proof actually observed the formerly accepted IPv4')
        _, old_rules = gates('before_exit_change_rules')
        good(all(native.live(old_rules, name) for name in ('healthy_ifaces', 'heartbeat_ifaces')),
             'the original matching permits are physically present')
        transaction = begin(auth, 'change_expected_exit')
        changed = native.wait(lambda: (lambda new: new if new.get('stamp') and
                              identity(new) != identity(prior['firewall']) else None)(
                                  native.sample('firewall.json')), 20, 'native apply publishes the changed exit policy')
        observed = observe('changed_expected_exit_before_new_probe')
        new_heartbeat = observed['heartbeat']
        good(not observed['heartbeat-progress'].get('running') and
             (not new_heartbeat or new_heartbeat.get('checked_uptime', 0) <= old_heartbeat['checked_uptime']),
             'no new official evidence exists when the changed expected IPv4 takes effect')
        snapshot, new_rules = gates('after_exit_change_before_new_probe_rules')
        good(snapshot['up'] < cutoff and all(not native.live(new_rules, name)
             for name in ('healthy_ifaces', 'heartbeat_ifaces')),
             'the changed exit policy cannot keep the old kernel allows before their original expiry')
        good(wire('wire_changed_exit_before_new_probe', before=cutoff) == 0,
             'the old matching official proof cannot forward any of the four paths under the new exit policy')
        RESULT.update(different_exit_policy=identity(changed) != identity(prior['firewall']),
                      old_exit_permit_deadline=cutoff, changed_exit_gate_snapshot=snapshot['up'],
                      changed_exit_old_wire=0)
    confirm(auth, transaction, 'change_expected_exit')

    def mismatch():
        heartbeat = native.sample('heartbeat.json')
        reported = heartbeat.get('exit_check') or {}
        if (heartbeat.get('checked_uptime', 0) > old_heartbeat['checked_uptime']
                and heartbeat.get('curl_code') == 0 and heartbeat.get('http_code') == 200
                and reported.get('outcome') == 'mismatch' and reported.get('observed') == actual
                and reported.get('expected') == wrong and heartbeat.get('allowed') is False
                and (heartbeat.get('lease_write') or {}).get('result') == 'revoked'
                and heartbeat.get('policy_instance') == changed.get('instance')):
            return heartbeat

    wrong_result = native.wait(mismatch, 65, 'real HTTPS verifies the now-unexpected IPv4')
    emit('real_mismatch_under_new_exit', heartbeat=wrong_result)
    good(wire('wire_after_actual_mismatch') == 0, 'actual HTTPS with the wrong IPv4 leaves four paths blocked')
    native.apply({'expected_exit4': actual})
    matching_rules('rules_after_matching_exit_restored')
    good(wire('wire_after_restoring_expected_exit') == 4, 'restoring the matching exit with fresh evidence recovers all four paths')
    RESULT.update(actual_wrong_exit=wrong_result['exit_check']['observed'],
                  expected_wrong_exit=wrong_result['exit_check']['expected'], confirmed_wrong_wire=0,
                  restored_matching_exit=actual)


def initial_settings():
    native.TRACE = SCHEDULER
    native.ensure_private()
    installed = native.verify_payload()
    profile = json.loads((OUT / 'client-profile.json').read_text())
    assert profile.get('available') and profile.get('client') == 'passwall'
    dns = native.run('nslookup', 'hb.pghb.app', '9.9.9.9')
    good('9.9.9.9' in dns and 'hb.pghb.app' in dns, 'isolated DNS resolves the official hostname')
    emit('private_dns', output=dns, reported_socks=profile['socks_port'])

    settings = native.protect_sources()
    settings.update(passwall_watch='0', client_auto_ports='0', socks_port=str(profile['socks_port']),
                    boot_guard='0', public_hb_recover='2', public_hb_fail='2', public_hb_timeout='3',
                    public_hb_interval='8', public_hb_sensitive_interval='1', exit_check='0',
                    diagnostics_enabled='0', diagnostics_interval='10', diagnostics_ttl='30')
    return installed, settings


def exercise(expected, verify_exit_change, prove_pending):
    installed, settings = initial_settings()
    native.apply(settings)
    native.wait(lambda: anchor(margin=9), 85, 'native official healthy baseline')
    good(probe('initial_wire') == 4, 'actual dual-stack TCP/UDP forwards before diagnostic edits')
    baseline = observe('before_save_only')
    _, old_gates = gates('rules_before_save_only')
    assert all(native.live(old_gates, name) for name in ('healthy_ifaces', 'heartbeat_ifaces'))
    saved = {'diagnostics_enabled': '1'}
    with sample_window('save_only'):
        auth = stage(saved)
        transaction = begin(auth, 'save_only')
        observe('save_only_unconfirmed')
        gates('rules_after_save_only_apply')
        first_wire = probe('wire_between_apply_and_confirmation')
        confirm(auth, transaction, 'save_only')
        fresh = native.wait(lambda: anchor(previous=baseline['heartbeat'].get('checked_uptime', 0)),
                            75, 'healthy official baseline after saving diagnostic settings')
        after = observe('after_save_only')
        second_wire = probe('wire_after_save_only_confirmation')
    good(second_wire == 4, 'four protected transports respond after the save-only observation')
    good(identity(after['firewall']) == identity(baseline['firewall']),
         'saving only diagnostic display options leaves the installed policy identity unchanged')
    observations = [json.loads(line) for line in TRACE.read_text().splitlines()]
    lost_after_good = any(row['stage'] == 'save_only_poll' and row['heartbeat'].get('last_ok') is True
                          and row['heartbeat'].get('raw_stamp') != baseline['heartbeat'].get('raw_stamp')
                          and row['heartbeat'].get('allowed') is False for row in observations)
    RESULT.update(save_only_mid_wire=first_wire, save_only_after_wire=second_wire,
                  save_only_raw_changed=after['heartbeat'].get('raw_stamp') != baseline['heartbeat'].get('raw_stamp'),
                  save_only_permission_reset=lost_after_good)
    if expected == 'retained':
        good(first_wire == 4 and not lost_after_good,
             'a healthy diagnostic-only save retains the existing native permission and actual data paths')

    if prove_pending:
        cancellations = [row['heartbeat'] for row in observations if row['stage'] == 'save_only_poll'
                         and (row['heartbeat'].get('lease_write') or {}).get('result') == 'cancelled']
        witnessed = next((hb for hb in cancellations if hb.get('committed_lease')), None)
        if witnessed:
            proof = witnessed['committed_lease']
            receipt = witnessed['lease_write']
            cutoff = min(proof['gate_expires_uptime'], proof['success_deadline'])
            good(proof['checked_uptime'] < witnessed['checked_uptime'] and receipt['checked_uptime'] < cutoff,
                 'the observed stale cancelled result leaves the distinctly older real proof intact')
            emit('natural_cancelled_intent_retains_original', heartbeat=witnessed, prior_cutoff=cutoff)
            RESULT.update(pending_save_evidence='natural_cancelled', pending_old_proof=proof['checked_uptime'],
                          pending_uncommitted_probe=witnessed['checked_uptime'], pending_original_deadline=cutoff)
        else:
            prove_pending_save()
            fresh = native.wait(anchor, 45, 'fresh same-policy evidence after the pending-save control')

    with sample_window('one_timeout'), ExitStack() as outer:
        auth = stage({'diagnostics_interval': '12'})
        native.wait(lambda: anchor(fresh['checked_uptime'], margin=15), 75,
                    'select a newly committed official gate with enough original lifetime')
        with ExitStack() as paused:
            native.pause(paused, 'heartbeat_watch')
            before = observe('before_diagnostic_save_and_timeout')
            heartbeat = before['heartbeat']
            cutoff = min(heartbeat['success_deadline'], heartbeat['gate_expires_uptime'])
            good(not before['heartbeat-progress'].get('running') and native.committed(heartbeat),
                 'the official watcher is drained and the original probe was actually committed')
            packet_before, old_gates = gates('rules_before_targeted_save')
            good(all(native.live(old_gates, name) for name in ('healthy_ifaces', 'heartbeat_ifaces')),
                 'both original nft permits are still present before the targeted save')
            transaction = begin(auth, 'save_then_timeout')
            config_value = native.run('uci', '-q', 'get', 'proxy_guard.main.diagnostics_interval').strip()
            assert config_value == '12', config_value
            fault(outer)
            resumed = native.up()
            good(resumed + 6 < cutoff, 'the original official permit still has usable lifetime when the watcher resumes')
            emit('before_resume', prior_cutoff=cutoff, router_observation=before['up'], resumed=resumed)
        hit = native.wait(lambda: wait_timeout(heartbeat['checked_uptime'], resumed),
                          max(.2, cutoff - native.up()), 'single armed connection produces a real curl timeout before the original gate expires')
        observed = observe('post_timeout')
        fault_rules = json.loads(native.run(*NS, 'nft', '-j', 'list', 'table', 'inet', TABLE))
        emit('fault_rules', nfts=fault_rules)
        affected = next(row['set'].get('elem', []) for row in fault_rules['nftables']
                        if row.get('set', {}).get('name') == 'once_ports')
        good(len(affected) == 1, 'the private peer affected exactly one authentic TCP connection')
        good(hit['checked_uptime'] < cutoff, 'the measured timeout completed before the prior official gate deadline')
        good(identity(observed['firewall']) == identity(before['firewall']),
             'the targeted diagnostic save retains the installed policy identity')
        packet_after, new_gates = gates('rules_after_targeted_timeout')
        returned = probe('wire_after_targeted_timeout',
                         before=cutoff if expected == 'retained' and not hit.get('last_ok') else None)
        retry = hit.get('retry') or {}
        RESULT.update(timeout_wire=returned, prior_cutoff=cutoff,
                      prior_logical_deadline=heartbeat['success_deadline'], old_copy=heartbeat['checked_uptime'],
                      timeout_checked=hit['checked_uptime'], timeout_started=hit['started_uptime'],
                      timeout_curl=hit['curl_code'], allowed_after=hit['allowed'],
                      raw_changed=hit.get('raw_stamp') != heartbeat.get('raw_stamp'),
                      heartbeat_gate_after=native.live(new_gates, 'heartbeat_ifaces'),
                      main_gate_after=native.live(new_gates, 'healthy_ifaces'),
                      table_sample=packet_after['up'], table_sample_before=packet_before['up'],
                      revocation=(hit.get('lease_write') or {}).get('result'),
                      explicit_confirmed_fault=hit.get('revoked_at'), retry=retry,
                      post_timeout_effective_deadline=hit.get('success_deadline'))
        if expected == 'retained':
            good(hit.get('allowed') is True and hit.get('revoked_at') == heartbeat.get('revoked_at')
                 and returned == 4 and all(native.live(new_gates, name) for name in
                                           ('heartbeat_ifaces', 'healthy_ifaces')),
                 'one genuine timeout after a diagnostic-only save preserves both actual gates and four data paths')
            if hit.get('last_ok'):
                good(retry.get('initial_curl') == 28 and retry.get('curl_code') == 0
                     and retry.get('http_code') == 200 and retry.get('ok') is True,
                     'any fresh allowance after the timeout comes from a successful real recovery HTTPS response')
            else:
                good(hit.get('last_success_uptime') == heartbeat.get('last_success_uptime')
                     and hit.get('success_deadline', float('inf')) <= cutoff
                     and hit.get('gate_expires_uptime', float('inf')) <= cutoff,
                     'the inconclusive actual timeout cannot extend the original physical deadline')
        confirm(auth, transaction, 'save_then_timeout')
    native.wait(lambda: anchor(previous=hit['checked_uptime']), 75, 'native official monitoring recovers after the one fault')
    good(probe('wire_after_targeted_recovery') == 4, 'four protected transports recover using fresh official observations')
    if verify_exit_change:
        with prepared_wire() as wire:
            test_exit_change(wire)
    good(native.verify_payload() == installed, f'all {installed} installed production files kept their package hashes')


def exit_only():
    installed, settings = initial_settings()
    settings.update(exit_check='1', expected_exit4='9.9.9.9')
    native.apply(settings)
    with prepared_wire() as wire:
        test_exit_change(wire, configured=True)
    good(native.verify_payload() == installed, f'all {installed} installed production files kept their package hashes')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expect', choices=('record', 'retained'), default='record')
    parser.add_argument('--verify-exit-change', action='store_true')
    parser.add_argument('--prove-pending', action='store_true')
    parser.add_argument('--exit-change-only', action='store_true')
    args = parser.parse_args()
    RESULT.update(expect=args.expect, verify_exit_change=args.verify_exit_change, exit_change_only=args.exit_change_only)
    try:
        if args.exit_change_only:
            exit_only()
        else:
            exercise(args.expect, args.verify_exit_change, args.prove_pending)
        RESULT['ok'] = True
    except Exception:
        RESULT['error'] = traceback.format_exc()
        print(RESULT['error'], flush=True)
    finally:
        for name in ('status.json', 'heartbeat.json', 'heartbeat-events.jsonl', 'events.jsonl',
                     'health-result.json', 'firewall.json', 'control-generation', 'setup-result.json'):
            path = RUNTIME / name
            if path.exists():
                (OUT / ('diagnostic-save-final-' + name)).write_bytes(path.read_bytes())
        (OUT / 'diagnostic-save-result.json').write_text(json.dumps(RESULT, indent=2) + '\n')
    return 0 if RESULT['ok'] else 1


if __name__ == '__main__':
    if sys.argv[1:] == ['--wire-peer']:
        print('READY', flush=True)
        for command in sys.stdin:
            assert command.strip() == 'probe'
            native.wire_peer()
    else:
        raise SystemExit(main())
