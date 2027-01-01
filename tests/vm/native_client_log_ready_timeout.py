#!/usr/bin/env python3
"""Hold an isolated OpenClash journal gap through one actual official timeout."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

from native_client_openclash_recovery import RESTART_EVIDENCE, RestartWatch
import native_client_recovery_wire as wire


OUT = Path('/mnt/pg-evidence')
RUNTIME = Path('/var/run/proxy-guard')
UNIT = Path('/usr/lib/proxy-guard/fast-state.uc')
RELEASE = Path('/etc/openwrt_release')


def native_unit():
    test = Path(__file__).with_name('fast_state_test.uc')
    with tempfile.TemporaryDirectory(prefix='pg-installed-fast-state-') as root:
        shutil.copy2(UNIT, root)
        shutil.copy2(test, root)
        result = subprocess.run(['ucode', test.name], cwd=root, timeout=30,
                                capture_output=True, text=True)
    record = {'exit': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr,
              'installed_module': str(UNIT), 'module_sha256': digest(UNIT),
              'test_sha256': digest(test)}
    (OUT/'installed-fast-state-unit.json').write_text(json.dumps(record, indent=2)+'\n')
    print(result.stdout, end='', flush=True)
    assert result.returncode == 0 and re.search(r'PASS [1-9]\d* fast state assertions', result.stdout), record


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_runtime(name):
    return json.loads((RUNTIME / name).read_text())


def stage_source(original):
    assert hashlib.sha256(original).hexdigest() == wire.CORE_HASH
    script = original.decode()
    first = script.index(' before_failure_probe=s.get(')
    last = script.index(" Path('/tmp/pg-integration-result.json').write_text", first)
    return script[:first] + " focused_log_timeout(globals())\n" + script[last:]


def wait_raw(reading, label, seconds):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        state = reading()
        if state:
            return state
        time.sleep(.1)
    raise AssertionError(label)


def same_official_timeout(beat, published, fast, ready_since, injected):
    checked = beat.get('checked_uptime', 0)
    return (beat.get('curl_code') == 28 and beat.get('exit_check',{}).get('outcome') == 'timeout' and
            beat.get('started_uptime', 0) >= ready_since and checked >= injected and
            published.get('inconclusive') is True and published.get('curl_code') == 28 and
            abs(published.get('checked_uptime', 0)-checked)<.005 and
            abs(fast.get('heartbeat_seen', 0)-checked)<.005)


def subsequent_stability(stage_trip):
    started = time.monotonic()
    outcome = {'scope':'post-log-recovery-stability', 'started_uptime':started,
               'window_seconds':100,'required_continuous_seconds':60,'samples':[],'ok':False}
    evidence = OUT/'post-log-recovery-stability.json'
    try:
        first = load_runtime('fast.json')
        stable_since = first.get('stable_since')
        assert first.get('phase')=='sensitive' and first.get('holding') is False and stable_since is not None, first
        assert first.get('trip')==stage_trip
        minimum_new_probe = stable_since + outcome['required_continuous_seconds']
        outcome.update({'original_generation':first.get('generation'),'original_trip':stage_trip,
                        'stable_since':stable_since,'minimum_new_probe':minimum_new_probe})
        while time.monotonic() < started+outcome['window_seconds']:
            fast = load_runtime('fast.json')
            work = load_runtime('status.json')
            sample = {'observed_uptime':time.monotonic(),
                      'fast':{k:fast.get(k) for k in ('phase','holding','trip','stale','stable_since','stable_elapsed',
                                                     'generation','probe_seen','updated_uptime')},
                      'worker':{k:work.get(k) for k in ('last_probe','last_probe_id','last_probe_ok',
                                                       'probe_started','updated_uptime','phase')},
                      'official':{k:work.get('heartbeat',{}).get(k)
                                  for k in ('last_ok','inconclusive','curl_code','allowed','checked_uptime',
                                            'lease_write','expires_uptime')}}
            outcome['samples'].append(sample)
            if (fast.get('trip')!=stage_trip or fast.get('generation')!=first.get('generation') or
                fast.get('holding') is not False or fast.get('stable_since')!=stable_since):
                outcome['result'] = 'original uninterrupted observation was reset'
                outcome['reset_sample'] = sample
                break
            if (fast.get('phase')=='normal' and fast.get('stable_elapsed',0)>=60 and
                work.get('last_probe_ok') is True and fast.get('probe_seen',0)==work.get('last_probe') and
                work['last_probe']>=minimum_new_probe and sample['official']['allowed'] is True):
                outcome.update({'ok':True,'result':'fresh accepted main probe after 60 uninterrupted seconds',
                                'accepted_sample':sample,'gate':wire.snapshot()})
                break
            time.sleep(.8)
        else:
            outcome['result'] = 'no matching qualified new main probe and normal phase inside the 100s observation'
    except (AssertionError, KeyError, TypeError, ValueError, OSError) as error:
        outcome['result'] = 'failed to collect the separate continuation evidence'
        outcome['error'] = repr(error)
    finally:
        outcome['finished_uptime'] = time.monotonic()
        evidence.write_text(json.dumps(outcome,indent=2)+'\n')
    print('INFO post-log recovery stability '+outcome['result'], flush=True)


def focused_log_timeout(context):
    run, ok, wait, outage = (context[name] for name in ('run','ok','wait','outage'))
    watch, recovery = context['watch'], context['recovery']
    profile = context['profile']
    configured = {key:run('uci','get','proxy_guard.main.'+key).stdout.strip()
                  for key in ('check_mode','public_hb_timeout','fast_wait_seconds','proxy_client')}
    watch.record('official-configuration', settings=configured, release=RELEASE.read_text())
    ok(configured == {'check_mode':'public','public_hb_timeout':'2','fast_wait_seconds':'15',
                      'proxy_client':'openclash'}, 'active official policy keeps the original 2s timeout and 15s confirmed-fault delay')
    before = wait(lambda view:view.get('enforcement') == 'allowing' and
                  view.get('fast_watch',{}).get('phase') == 'normal' and
                  view.get('fast_watch',{}).get('log_watch',{}).get('available') is True,
                  'the actual OpenClash service, traffic and journal are healthy before fault simulation', 155)
    journal = Path(profile['log_path'])
    backup = journal.with_suffix('.proxy-guard-test-previous')
    assert journal == Path('/tmp/openclash.log') and journal.is_file() and not backup.exists()
    watch.start_recovery(profile)
    watch.record('baseline', status=before, gate=wire.snapshot(), journal_inode=journal.stat().st_ino)
    fault = False
    try:
        with Path('/var/lock/proxy-guard-fast.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            journal.rename(backup)
        watch.record('journal-removed', path=str(journal), preserved_inode=backup.stat().st_ino)
        gap = wait_raw(lambda:(fast if fast.get('holding') is True and fast.get('phase')=='log_wait'
                              and fast.get('log_pending') is True and
                              fast.get('log_watch',{}).get('available') is False else None)
                       if (fast:=load_runtime('fast.json')) else None,
                       'actual lost journal never entered the held log-wait phase', 16)
        ok(gap.get('all_up') is True, 'the lost journal closes access while real required listeners are up')
        outage(True)
        fault = True
        injected = time.monotonic()
        watch.record('private-https-drop-enabled', injected=injected, held_at_injection=gap)
        ready = wait_raw(lambda:(fast if fast.get('phase')=='sensitive' and fast.get('holding') is True
                                  and fast.get('notice')=='log_ready' and
                                  fast.get('log_watch',{}).get('readiness')=='ready' else None)
                         if (fast:=load_runtime('fast.json')) else None,
                         'missing-journal prerequisites never completed native verification', 45)
        watch.record('log-ready-held', fast=ready, gate=wire.snapshot())
        ok(ready.get('log_recovery') is True and ready.get('log_pending') is False and
           ready.get('all_up') is True and ready.get('wait_remaining')==0 and
           ready.get('trip')==gap.get('trip') and ready.get('identities')==gap.get('identities'),
           'owned listeners, SOCKS and actual forwarding rules qualify, but the service gate still needs new proof')

        def answered_timeout():
            beat = load_runtime('heartbeat.json')
            published = load_runtime('status.json').get('heartbeat', {})
            fast = load_runtime('fast.json')
            if same_official_timeout(beat, published, fast, ready['probe_after'], injected):
                return beat, published, fast
            return None

        beat, published, reacted = wait_raw(answered_timeout,
            'new actual curl 28 did not reach the native fast-watch decision', 40)
        at_timeout = wire.snapshot()
        watch.record('native-timeout-decision', heartbeat=beat, published_heartbeat=published,
                     fast=reacted, gate=at_timeout)
        ok(beat.get('last_ok') is False and beat.get('allowed') is False and
           beat.get('received_http_status') in (None, 0),
           'a new real HTTPS timeout after log readiness has neither confirmed connectivity nor an exit result')
        ok(reacted.get('holding') is True and reacted.get('phase')=='sensitive' and
           reacted.get('wait_remaining')==0 and not reacted.get('delay_until') and
           reacted.get('trip')==ready.get('trip') and reacted.get('identities')==ready.get('identities') and
           reacted.get('all_up') is True and reacted.get('stale') is False,
           'a consumed unanswered HTTPS round keeps the existing hold without a new 15s delay or trip')
        closed = context['fresh_paths']()
        still_closed = wire.snapshot()
        last = load_runtime('fast.json')
        watch.record('held-wire', result=closed, gate=still_closed, fast=last)
        ok(closed == dict.fromkeys(wire.PATHS,False) and
           'service_ifaces' in at_timeout.get('missing',[]) and 'service_ifaces' in still_closed.get('missing',[]) and
           last.get('holding') is True and last.get('phase')=='sensitive' and
           last.get('trip')==ready.get('trip') and last.get('wait_remaining')==0,
           'the actual service gate and four new IPv4/IPv6 TCP and UDP exchanges stay blocked while verifying')
        recovery.prepare(context['child_code'])
        outage(False)
        fault = False
        restored_at = time.monotonic()
        recovery.beginning('log-ready-timeout', 65)
        watch.record('private-https-restored', restored_at=restored_at)
        qualified = wait(lambda view:view.get('enforcement')=='allowing' and
                         view.get('last_probe_ok') is True and
                         view.get('last_probe_id',0)>before.get('last_probe_id',0) and
                         (view.get('heartbeat') or {}).get('last_success_uptime',0)>=restored_at and
                         view.get('fast_watch',{}).get('phase')=='sensitive' and
                         view.get('fast_watch',{}).get('holding') is False,
                         'only newly successful official and primary probes release the log recovery hold', 65)
        result = recovery.check('log-ready-timeout', qualified)
        watch.record('reopened-wire', result=result, gate=wire.snapshot(), status=qualified)
        ok(result == dict.fromkeys(wire.PATHS,True),
           'four new real IPv4/IPv6 TCP and UDP exchanges resume on the newly verified gates')
        subsequent_stability(ready['trip'])
    finally:
        if fault:
            outage(False)
        if backup.exists() and not journal.exists():
            backup.rename(journal)


def main():
    assert os.geteuid()==0 and Path('/etc/pgvm-fixture').is_file() and OUT.is_mount()
    assert sys.argv[1:]==['ocr','openclash'] and os.getenv('PG_TEST_CHECK_MODE')=='public'
    assert not os.getenv('PG_TEST_PUBLIC_TIMEOUT') and not os.getenv('PG_TEST_FIXTURE_HTTPS_KEY')
    assert "DISTRIB_ID='ImmortalWrt'" in RELEASE.read_text() and "DISTRIB_RELEASE='24." in RELEASE.read_text()
    native = Path(__file__).with_name('native_client_guard.py')
    script = compile(stage_source(native.read_bytes()), str(native)+' [log-ready timeout]', 'exec')
    native_unit()
    RESTART_EVIDENCE.unlink(missing_ok=True)
    watch = RestartWatch()
    recovery = wire.WireRecovery()
    watch.record('fixture', installed_module=digest(UNIT), native_script_sha256=wire.CORE_HASH,
                 fixture_sha256=digest(Path(__file__)), openclash_witness_sha256=digest(
                     Path(__file__).with_name('native_client_openclash_recovery.py')))
    values = {'__name__':'__main__','__file__':str(native),'watch':watch,'recovery':recovery,
              'focused_log_timeout':focused_log_timeout}
    try:
        exec(script, values)
    finally:
        watch.close()
        recovery.stop()


if __name__ == '__main__':
    main()
