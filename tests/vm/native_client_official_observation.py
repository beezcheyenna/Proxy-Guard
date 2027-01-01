#!/usr/bin/env python3
"""Preserve both original official observation windows and any verified continuation."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import hashlib
import os
from pathlib import Path
import sys

import native_client_recovery_complete as combined
import native_client_recovery_wire as flow
import native_client_stability_window as stable

STABILITY_SHA = 'b4d6a896ca2f1d84e5d9ac3fde41149a9f3a86bf102a44ccd8c01f152140f797'


def observed_source(original):
    assert hashlib.sha256(original).hexdigest() == flow.CORE_HASH
    script = original.decode()
    substitutions = (
        ('def status(live=False):', 'def status(live=False, with_sample=False):'),
        ("   history.write(json.dumps({'observed_monotonic': time.monotonic(), 'status': result}) + '\\n')\n return result",
         "   sample = stability_sample(result)\n   history.write(json.dumps(sample) + '\\n')\n return (result, sample) if with_sample else result"),
        (" outage(False)\n s=wait(lambda s:s.get('enforcement')=='allowing' and (s.get('fast_watch')or{}).get('phase')=='sensitive','after sensitive failure recovery repeats the delay and resumes observation',50)",
         " outage(False)\n fault_removed = time.monotonic()\n s=wait(lambda s:s.get('enforcement')=='allowing' and (s.get('fast_watch')or{}).get('phase')=='sensitive','after sensitive failure recovery repeats the delay and resumes observation',50)"),
        (" run('/etc/init.d/'+client,'start',timeout=240)",
         " restarted_at = time.monotonic()\n run('/etc/init.d/'+client,'start',timeout=240)"),
    )
    for old, new in substitutions:
        assert script.count(old) == 1
        script = script.replace(old, new)
    predicate = "lambda s:s.get('enforcement')=='allowing' and (s.get('fast_watch')or{}).get('phase')=='normal'"
    for stage, label, seconds, boundary in (
        ('sensitive_recovery', stable.STABLE_LABEL, 80, 'fault_removed'),
        ('service_restart', stable.RESTART_LABEL, 100, 'restarted_at'),
    ):
        old = f's=wait({predicate},{label!r},{seconds})'
        new = f's=stability.wait_for_normal({stage!r},{label!r},{seconds},{boundary})'
        assert script.count(old) == 1
        script = script.replace(old, new)
    stamp = "'seconds':time.monotonic()-began"
    assert script.count(stamp) == 2
    return script.replace(stamp, stamp + ",'stability_observation':stability.outcomes")


def main():
    assert os.geteuid() == 0 and Path('/etc/pgvm-fixture').exists() and flow.EVIDENCE.parent.is_mount()
    assert len(sys.argv) == 3 and os.getenv('PG_TEST_CHECK_MODE') == 'public'
    assert os.getenv('PG_TEST_OFFICIAL_OBSERVATION') == 'bounded'
    assert not os.getenv('PG_TEST_PUBLIC_TIMEOUT') and not os.getenv('PG_TEST_FIXTURE_HTTPS_KEY')
    assert combined.sha(flow.__file__) == combined.WIRE_FIXTURE_SHA
    assert combined.sha(stable.__file__) == STABILITY_SHA
    native = Path(__file__).with_name('native_client_guard.py')
    script = observed_source(native.read_bytes())
    flow.EVIDENCE.write_text('')
    stable.CONTINUATION_LOG.unlink(missing_ok=True)
    flow.record(event='fixture', native_script_sha256=flow.CORE_HASH, fixture_script_sha256=combined.sha(__file__),
                recovery_wire_sha256=combined.WIRE_FIXTURE_SHA, stability_observation_sha256=STABILITY_SHA)
    witness = flow.WireRecovery()
    context = {'__name__': '__main__', '__file__': str(native), 'stability_sample': stable.capture_sample}
    context['stability'] = stable.StabilityObservation(context, witness)
    try:
        exec(compile(script, str(native) + ' [official stability witness]', 'exec'), context)
    finally:
        witness.stop()


if __name__ == '__main__':
    main()
