"""Capture the original observation deadline and bound a second evidence window."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import json
from pathlib import Path
import time

from native_client_recovery_wire import snapshot

CONTINUATION_LOG = Path('/mnt/pg-evidence/stability-continuation.json')
STABLE_LABEL = '60 seconds of stable monitoring returns to normal mode'
RESTART_LABEL = 'native client restart completes stable observation'


def capture_sample(view):
    sample = {'observed_monotonic': time.monotonic(), 'status': view}
    try:
        raw = json.loads(Path('/var/run/proxy-guard/fast.json').read_text())
        fields = ('stable_since', 'phase', 'holding', 'updated_uptime', 'probe_seen',
                  'probe_after', 'probe_floor', 'all_up', 'stale', 'log_pending', 'episode')
        sample['fast_state'] = {key: raw.get(key) for key in fields}
    except (OSError, ValueError):
        pass
    return sample


def observation_samples(started):
    return [row for line in Path('/tmp/pg-native-status-history.jsonl').read_text().splitlines()
            if (row := json.loads(line))['observed_monotonic'] >= started]


def match_later_natural_expiry(rows, events, fault_removed, observation_begin):
    allowed_proofs = {}
    candidates = []
    for sample in rows:
        view = sample['status']
        heartbeat = view.get('heartbeat') or {}
        success = heartbeat.get('last_success_uptime')
        commit = heartbeat.get('lease_write') or {}
        gate = commit.get('gate_expires_uptime')
        incident = ((view.get('fast_watch') or {}).get('episode') or {}).get('id')
        if heartbeat.get('last_ok') is True and heartbeat.get('allowed') is True and incident:
            allowed_proofs[success, incident] = heartbeat.get('revoked_at')
        previous = (success, incident)
        if previous not in allowed_proofs:
            continue
        if (heartbeat.get('curl_code') != 28 or heartbeat.get('inconclusive') is not True
                or heartbeat.get('revoked_at') != allowed_proofs[previous]
                or not isinstance(gate, (int, float))
                or not fault_removed <= heartbeat.get('started_uptime', 0)
                    <= heartbeat.get('checked_uptime', 0) < gate):
            continue
        candidates.append((gate, incident, sample))
    for event in reversed(events):
        episode = event.get('incident') or {}
        if (event.get('event') != 'fast_permit_expired' or episode.get('phase') != 'sensitive'
                or episode.get('holding') is not True or episode.get('wait_remaining') != 0):
            continue
        expired = episode.get('started_uptime', 0) + episode.get('elapsed', 0)
        if expired + 1 < observation_begin:
            continue
        for gate, incident, sample in reversed(candidates):
            if incident == episode.get('id') and gate - 1 <= expired <= gate + 12:
                return {'unanswered_round': sample, 'original_kernel_expiry': gate,
                        'expiry_event': event, 'expiry_uptime_rounded': expired}
    return None


def post_milestone_probe(row):
    view = row['status']
    displayed = view.get('fast_watch') or {}
    raw = row.get('fast_state') or {}
    episode = displayed.get('episode') or {}
    duration = displayed.get('stable_required')
    elapsed = displayed.get('stable_elapsed')
    since = raw.get('stable_since')
    probe = view.get('last_probe')
    probestart = view.get('probe_started')
    raw_time = raw.get('updated_uptime')
    freshness = view.get('lease_seconds')
    if (not episode.get('id') or episode['id'] != (raw.get('episode') or {}).get('id')
            or displayed.get('phase') != raw.get('phase')
            or not all(isinstance(x, (float, int)) for x in (since, probe, probestart, raw_time, freshness, duration, elapsed))
            or duration != 60 or elapsed < duration):
        return False
    return (view.get('enforcement') == 'allowing' and view.get('phase') == 'healthy'
            and (view.get('permit') or {}).get('verified') is True
            and (view.get('heartbeat') or {}).get('allowed') is True
            and raw.get('holding') is False and raw.get('all_up') is True
            and raw.get('stale') is False and raw.get('log_pending') is False
            and view.get('last_probe_ok') is True and view.get('probe_running') is False
            and probe >= since + duration and 0 <= raw_time - probe <= freshness
            and probestart >= (raw.get('probe_after') or 0) and probe > (raw.get('probe_floor') or 0)
            and (raw.get('probe_seen') or 0) >= probe)


def unanswered_at_milestone(row, fault_removed):
    view = row['status']
    fast = view.get('fast_watch') or {}
    hb = view.get('heartbeat') or {}
    deadline = (hb.get('lease_write') or {}).get('gate_expires_uptime')
    episode = fast.get('episode') or {}
    duration = fast.get('stable_required')
    elapsed = fast.get('stable_elapsed')
    episode_start = episode.get('started_uptime')
    episode_elapsed = episode.get('elapsed')
    last_probe = view.get('last_probe')
    if not all(isinstance(x, (int, float)) for x in (elapsed, episode_start, episode_elapsed, deadline, last_probe)):
        return False
    milestone = episode_start + episode_elapsed - elapsed + 60
    return (view.get('enforcement') == 'allowing' and (view.get('permit') or {}).get('verified') is True
            and fast.get('phase') == 'sensitive' and duration == 60 and elapsed >= duration
            and fast.get('holding') is False and hb.get('allowed') is True
            and hb.get('inconclusive') is True and hb.get('curl_code') == 28
            and fault_removed <= hb.get('started_uptime',0) <= hb.get('checked_uptime',0) < deadline
            and (view.get('last_probe_ok') is not True or last_probe < milestone))


class StabilityObservation:
    def __init__(self, native, wire):
        self.native = native
        self.wire = wire
        self.outcomes = {}

    def wait_for_normal(self, stage, label, limit, fault_removed):
        wait, status, ok, run = (self.native[name] for name in ('wait', 'status', 'ok', 'run'))
        begin = time.monotonic()
        initial = {'begin_uptime': begin, 'limit_seconds': limit, 'required_continuous_seconds': 60}
        stages = json.loads(CONTINUATION_LOG.read_text()) if CONTINUATION_LOG.is_file() else {}
        report = {'fault_removed_uptime': fault_removed, 'initial': initial}
        stages[stage] = report

        def save():
            CONTINUATION_LOG.write_text(json.dumps(stages, indent=2))

        try:
            view = wait(lambda state: state.get('enforcement') == 'allowing'
                        and (state.get('fast_watch') or {}).get('phase') == 'normal', label, limit)
            initial.update(passed=True, finished_uptime=time.monotonic(), terminal_status=view)
            self.outcomes[stage] = 'strict-window-passed'
            save()
            return view
        except AssertionError as failure:
            if not str(failure).startswith(label + ': '):
                raise
            rows = observation_samples(fault_removed)
            strict_rows = [row for row in rows if row['observed_monotonic'] >= begin]
            max_elapsed = max(((row['status'].get('fast_watch') or {}).get('stable_elapsed') or 0
                               for row in strict_rows), default=0)
            initial.update(passed=False, finished_uptime=time.monotonic(), error=str(failure),
                           max_stable_elapsed=max_elapsed, original_status_samples=strict_rows)
            self.outcomes[stage] = 'strict-window-failed'
            save()
            accepted = next((row for row in strict_rows if post_milestone_probe(row)), None)
            if accepted:
                report['qualified_without_normal'] = accepted
                save()
                raise
            event_log = Path('/var/run/proxy-guard/fast-events.jsonl')
            events = [json.loads(line) for line in event_log.read_text().splitlines() if line] if event_log.is_file() else []
            expired = match_later_natural_expiry(rows, events, fault_removed, begin)
            unanswered = next((row for row in reversed(strict_rows) if unanswered_at_milestone(row, fault_removed)), None)
            if not expired and not unanswered:
                raise
            tables = json.loads(run('ip', 'netns', 'exec', 'pgwan', 'nft', '-j', 'list', 'tables').stdout)
            if any((node.get('table') or {}).get('name') == 'pg_fixture_outage' for node in tables['nftables']):
                raise

        started = time.monotonic()
        continuation = {'begin_uptime': started, 'limit_seconds': 120,
                        'trigger': {'natural_expiry': expired, 'milestone_unanswered': unanswered},
                        'fixture_tables_at_start': tables, 'passed': False}
        report['continuation'] = continuation
        self.outcomes[stage] = 'continued-window-failed'
        save()
        try:
            self.wire.prepare(self.native['child_code'])
            while time.monotonic() < started + continuation['limit_seconds']:
                view, latest = status(with_sample=True)
                if post_milestone_probe(latest):
                    continuation['stable_status'] = latest
                    if (view.get('fast_watch') or {}).get('phase') != 'normal':
                        raise AssertionError('Qualified post-milestone main probe was consumed without entering normal mode')
                    before = snapshot()
                    wire_stage = f'stability-{stage}'
                    paths, _, _ = self.wire.wave(wire_stage, 1, before)
                    continuation['wire'] = {'stage': wire_stage, 'results': paths}
                    if not all(paths.values()) or before.get('missing') != []:
                        raise AssertionError('The continued stable observation did not verify all four forwarding paths')
                    continuation['passed'] = True
                    self.outcomes[stage] = 'continued-window-passed'
                    ok(True, label)
                    return view
                time.sleep(.7)
            raise AssertionError('No verified uninterrupted 60-second observation with a qualifying main probe during the single continuation')
        except Exception as failure:
            continuation['error'] = str(failure)
            raise
        finally:
            continuation['finished_uptime'] = time.monotonic()
            save()
            self.wire.stop()
