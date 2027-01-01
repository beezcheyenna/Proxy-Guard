#!/usr/bin/env python3
"""Run the unchanged native assertions with timestamped recovery wire windows."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import hashlib
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time

CORE_HASH = '78fdc792a71a2eeee92424f2c5d0be927782fbd06d81b7976ab733c3377d96f9'
GATES = ('healthy_ifaces', 'heartbeat_ifaces', 'service_ifaces')
PATHS = {'tcp4': '10.77.0.2', 'udp4': '10.77.0.2', 'tcp6': 'fd77:88::2', 'udp6': 'fd77:88::2'}
EVIDENCE = Path('/mnt/pg-evidence/recovery-same-frame.jsonl')
FLOW = Path('/tmp/pg-native-flow-history.jsonl')
RUNTIME = Path('/var/run/proxy-guard')


def record(**fields):
    with EVIDENCE.open('a') as output:
        output.write(json.dumps(fields) + '\n')


def read_state(name, fields):
    try:
        document = json.loads((RUNTIME / name).read_text())
    except FileNotFoundError:
        return {}
    return {key: document.get(key) for key in fields}


def snapshot():
    started = time.monotonic()
    try:
        dump = subprocess.run(['nft', '-j', 'list', 'table', 'inet', 'proxy_guard'],
                              capture_output=True, text=True, check=True, timeout=8)
        rows = json.loads(dump.stdout)['nftables']
        finished = time.monotonic()
        gates = {}
        counters = []
        for row in rows:
            gate = row.get('set') or {}
            if gate.get('name') in GATES:
                members = [entry.get('elem', entry) if isinstance(entry, dict) else {'val': entry}
                           for entry in gate.get('elem', [])]
                gates[gate['name']] = next((value for value in members if value.get('val') == 'br-lan'), None)
            rule = row.get('rule') or {}
            if rule.get('chain') in ('decision', 'reply_decision'):
                for expr in rule['expr']:
                    if 'counter' in expr:
                        counters.append({'chain': rule['chain'], 'handle': rule.get('handle'),
                                         'comment': rule.get('comment'), **expr['counter']})
        if set(gates) != set(GATES):
            raise ValueError('Actual Proxy Guard table did not contain all three declared sets')
        missing = [name for name, entry in gates.items() if entry is None]
        remaining = [entry.get('expires') for entry in gates.values() if entry is not None]
        # An expires=0 entry is a current member. The whole-second display can
        # certify no positive remaining interval for it.
        known_until = (started + min(remaining) if not missing and
                       all(type(value) in (int, float) and value >= 0 for value in remaining) else None)
        heartbeat = read_state('heartbeat.json', (
            'last_ok', 'allowed', 'curl_code', 'last_success_uptime', 'revoked_at', 'checked_uptime',
            'success_deadline', 'policy_epoch', 'policy_instance', 'generation', 'lease_write',
        ))
        fast = read_state('fast.json', ('generation', 'trip', 'holding', 'phase', 'all_up',
                                         'updated_uptime', 'heartbeat_seen'))
        control = (RUNTIME / 'control-generation')
        identity = [control.read_text().strip() if control.exists() else 'initial', heartbeat.get('generation'),
                    heartbeat.get('policy_epoch'), fast.get('generation'), fast.get('trip')]
        if any(value is None for value in identity):
            identity = None
        return {'started': started, 'finished': finished, 'sampled_state': time.monotonic(),
                'members': gates, 'missing': missing, 'known_open_until': known_until,
                'identity': identity, 'heartbeat': heartbeat, 'fast': fast, 'shared_counters': counters}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        return {'started': started, 'finished': time.monotonic(), 'error': str(error)}


def read_reply(process, seconds):
    if not select.select([process.stdout], [], [], seconds)[0]:
        raise RuntimeError('Timed out reading recovery flow process evidence')
    line = process.stdout.readline()
    if not line:
        raise RuntimeError('Recovery flow process closed before writing its evidence')
    return json.loads(line)


def flow_rows(process):
    if not FLOW.is_file():
        return []
    # A child might be logging its final line while the reader samples.
    rows = [json.loads(line) for line in FLOW.read_text().splitlines(keepends=True) if line.endswith('\n')]
    return [row for row in rows if row.get('pid') == process['pid'] and row['uptime'] >= process['uptime']]


def flow_windows(rows, result, completed):
    windows = {}
    for name, address in PATHS.items():
        events = {row['event']: row for row in rows if row['name'] == name}
        connecting = events.get('connecting') or {}
        if not connecting or connecting['local'][0] != address:
            raise RuntimeError(f'Recovery trace does not identify the expected source for {name}')
        action = (events.get('sending') or {}).get('uptime', connecting['uptime'])
        last = events.get('received') or events.get('error') or {}
        windows[name] = {'began': connecting['uptime'], 'wire_started': action,
                         'ended': last.get('uptime', completed), 'echo': result[name]}
    return windows


def same_episode(first, other):
    return bool(first.get('identity')) and first['identity'] == other.get('identity')


def classify(first, during, last, windows):
    decisions = {}
    for name, observed in windows.items():
        if observed['echo']:
            decisions[name] = 'echo'
        elif (first.get('known_open_until') is not None and observed['ended'] < first['known_open_until']
              and all(sample.get('missing') == [] and same_episode(first, sample)
                      and first['heartbeat'].get('revoked_at') == sample['heartbeat'].get('revoked_at')
                      for sample in (during, last))):
            decisions[name] = 'failed-in-observed-open-window'
        elif (during.get('missing') and same_episode(first, during)
              and observed['wire_started'] <= during['started'] <= during['finished'] <= observed['ended']):
            decisions[name] = 'missing-gate-during-attempt'
        else:
            decisions[name] = 'failed-with-uncertain-window'
    return decisions


def renewed(first, closed, current):
    prior = (first.get('heartbeat') or {}).get('lease_write') or {}
    heartbeat = current.get('heartbeat') or {}
    commit = heartbeat.get('lease_write') or {}
    fast = current.get('fast') or {}
    old_deadline = prior.get('gate_expires_uptime')
    gate_deadline = commit.get('gate_expires_uptime')
    checked = commit.get('checked_uptime')
    opened = current.get('known_open_until')
    return (same_episode(first, current) and current.get('missing') == [] and
            opened is not None and opened > time.monotonic() and fast.get('phase') == 'sensitive' and
            fast.get('holding') is False and fast.get('all_up') is True and heartbeat.get('last_ok') is True and
            heartbeat.get('curl_code') == 0 and heartbeat.get('allowed') is True and
            heartbeat.get('revoked_at') == first['heartbeat'].get('revoked_at') and
            commit.get('result') == 'applied' and commit.get('revocation') is False and
            isinstance(old_deadline, (float, int)) and isinstance(checked, (float, int)) and
            isinstance(gate_deadline, (float, int)) and checked >= closed['started'] and
            gate_deadline > old_deadline and
            heartbeat.get('last_success_uptime', 0) > first['heartbeat'].get('last_success_uptime', 0))


class WireRecovery:
    def __init__(self):
        self.process = None
        self.child_code = None
        self.ready = None
        self.deadline = None

    def stop(self):
        if self.process is None:
            return
        child, self.process = self.process, None
        if child.poll() is None:
            child.kill()
        child.communicate(timeout=8)

    def prepare(self, child_code):
        assert self.process is None
        self.child_code = child_code
        marker = 'for line in sys.stdin:\n'
        assert child_code.count(marker) == 1
        code = child_code.replace(marker, "print(json.dumps(dict(ready=True,pid=os.getpid(),"
                                  "uptime=time.monotonic())),flush=True)\n" + marker)
        self.process = subprocess.Popen(['ip', 'netns', 'exec', 'pglan', 'python3', '-u', '-c', code],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        text=True)
        self.ready = read_reply(self.process, 16)
        assert self.ready['ready'] is True and self.ready['pid'] > 1

    def beginning(self, stage, limit):
        self.deadline = time.monotonic() + limit
        record(event='recovery-start', stage=stage, deadline=self.deadline,
               fixture_outage_removed_uptime=self.deadline-limit, process_ready=self.ready)

    def wave(self, stage, attempt, before):
        child = self.process
        ready = self.ready
        triggered = time.monotonic()
        child.stdin.write('check\n')
        child.stdin.flush()
        # The already-running child opens its sockets independently. Give the
        # first packets a short chance to reach the trace before the middle read.
        while time.monotonic() < triggered + .48:
            sent = {row['name'] for row in flow_rows(ready) if row['event'] in ('sending', 'error')}
            if {'udp4', 'udp6'} <= sent:
                break
            time.sleep(.015)
        during = snapshot()
        result = read_reply(child, 8)
        finished = time.monotonic()
        after = snapshot()
        child.stdin.close()
        child.stdin = None
        child.wait(timeout=8)
        assert child.returncode == 0
        self.stop()
        assert set(result) == set(PATHS) and all(type(value) is bool for value in result.values())
        windows = flow_windows(flow_rows(ready), result, finished)
        assessment = classify(before, during, after, windows)
        record(event='flow-wave', stage=stage, attempt=attempt, child=ready, triggered=triggered,
               returned=finished, before=before, during=during, after=after,
               result=result, windows=windows, assessment=assessment)
        return result, assessment, during

    def check(self, stage, view):
        before = snapshot()
        record(event='recovery-live-status', stage=stage, checked=time.monotonic(),
               enforcement=view.get('enforcement'), heartbeat=view.get('heartbeat'),
               fast=view.get('fast_watch'))
        first, assessment, closed = self.wave(stage, 1, before)
        if all(first.values()):
            return first
        failed = {name for name, value in first.items() if not value}
        if not all(assessment[name] == 'missing-gate-during-attempt' for name in failed):
            record(event='retry-ineligible', stage=stage, assessment=assessment)
            return first
        self.prepare(self.child_code)
        while time.monotonic() < self.deadline:
            current = snapshot()
            record(event='waiting-for-new-gate', stage=stage, sample=current)
            if renewed(before, closed, current) and time.monotonic() < self.deadline:
                second, _, _ = self.wave(stage, 2, current)
                return second
            time.sleep(.5)
        record(event='retry-expired', stage=stage, deadline=self.deadline, observed=time.monotonic())
        self.stop()
        return first


def patched_source(original):
    assert hashlib.sha256(original).hexdigest() == CORE_HASH
    execution = original.decode()
    assert execution.count('\n outage(True)') == 2
    execution = execution.replace('\n outage(True)', '\n same_frame.prepare(child_code)\n outage(True)')
    stages = (
        ('initial', 65, 's=wait_for_initial_recovery()', 'new TCP/UDP IPv4/IPv6 connections work after release'),
        ('sensitive', 50, "s=wait(lambda s:s.get('enforcement')=='allowing' and (s.get('fast_watch')or{}).get('phase')=='sensitive','after sensitive failure recovery repeats the delay and resumes observation',50)",
         'IPv4/IPv6 TCP/UDP work again after a sensitive-period fault'),
    )
    for stage, limit, wait_line, label in stages:
        old = f"\n outage(False)\n {wait_line}\n fresh(True,{label!r})"
        new = (f"\n outage(False)\n same_frame.beginning({stage!r},{limit})\n {wait_line}\n"
               f" reply=same_frame.check({stage!r},s)\n"
               f" ok(all(v is True for v in reply.values()),{label!r}+' '+json.dumps(reply))")
        assert execution.count(old) == 1
        execution = execution.replace(old, new)
    return execution


def run():
    assert os.geteuid() == 0 and Path('/etc/pgvm-fixture').exists() and EVIDENCE.parent.is_mount()
    assert os.getenv('PG_TEST_CHECK_MODE') == 'public'
    assert not os.getenv('PG_TEST_PUBLIC_TIMEOUT') and not os.getenv('PG_TEST_FIXTURE_HTTPS_KEY')
    native = Path(__file__).with_name('native_client_guard.py')
    execution = patched_source(native.read_bytes())
    assert len(sys.argv) == 3
    EVIDENCE.write_text('')
    record(event='fixture', native_script_sha256=CORE_HASH,
           fixture_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    fixture = WireRecovery()
    try:
        exec(compile(execution, str(native) + ' [recovery wire fixture]', 'exec'),
             {'__name__': '__main__', '__file__': str(native), 'same_frame': fixture})
    finally:
        fixture.stop()


if __name__ == '__main__':
    run()
