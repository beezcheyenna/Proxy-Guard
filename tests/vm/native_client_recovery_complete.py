#!/usr/bin/env python3
"""Combine the same-frame native recovery evidence and bounded stability witness."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import hashlib
import os
from pathlib import Path
import sys

import native_client_recovery_wire as flow
import native_client_stability_window as stable

WIRE_FIXTURE_SHA = '2a4a78f9ed3aa2a7c37e49a4532032a95f2e4f26c316d584c33f235d27dc700e'


def witnessed_source(original):
    script = flow.patched_source(original)
    substitutions = (
        ('def status(live=False):', 'def status(live=False, with_sample=False):'),
        ("   history.write(json.dumps({'observed_monotonic': time.monotonic(), 'status': result}) + '\\n')\n return result",
         "   sample = stability_sample(result)\n   history.write(json.dumps(sample) + '\\n')\n return (result, sample) if with_sample else result"),
        (" same_frame.beginning('sensitive',50)", " fault_removed = time.monotonic()\n same_frame.beginning('sensitive',50)"),
        (" run('/etc/init.d/'+client,'start',timeout=240)",
         " restarted_at = time.monotonic()\n run('/etc/init.d/'+client,'start',timeout=240)"),
    )
    condition = "lambda s:s.get('enforcement')=='allowing' and (s.get('fast_watch')or{}).get('phase')=='normal'"
    stages = (
        ('sensitive_recovery', stable.STABLE_LABEL, 80, 'fault_removed'),
        ('service_restart', stable.RESTART_LABEL, 100, 'restarted_at'),
    )
    for old, new in substitutions:
        assert script.count(old) == 1
        script = script.replace(old, new)
    for stage, label, seconds, boundary in stages:
        old = f's=wait({condition},{label!r},{seconds})'
        new = f's=stability.wait_for_normal({stage!r},{label!r},{seconds},{boundary})'
        assert script.count(old) == 1
        script = script.replace(old, new)
    stamp = "'seconds':time.monotonic()-began"
    assert script.count(stamp) == 2
    return script.replace(stamp, stamp + ",'stability_observation':stability.outcomes")


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    assert os.geteuid() == 0 and Path('/etc/pgvm-fixture').exists() and flow.EVIDENCE.parent.is_mount()
    assert sys.argv[1:] == ['pwxr', 'passwall'] and os.getenv('PG_TEST_CHECK_MODE') == 'public'
    assert not os.getenv('PG_TEST_PUBLIC_TIMEOUT') and not os.getenv('PG_TEST_FIXTURE_HTTPS_KEY')
    assert sha(flow.__file__) == WIRE_FIXTURE_SHA
    native = Path(__file__).with_name('native_client_guard.py')
    script = witnessed_source(native.read_bytes())
    flow.EVIDENCE.write_text('')
    stable.CONTINUATION_LOG.unlink(missing_ok=True)
    flow.record(event='fixture', native_script_sha256=flow.CORE_HASH, fixture_script_sha256=sha(__file__),
                recovery_wire_sha256=WIRE_FIXTURE_SHA, stability_observation_sha256=sha(stable.__file__))
    witness = flow.WireRecovery()
    context = {'__name__': '__main__', '__file__': str(native),
               'same_frame': witness, 'stability_sample': stable.capture_sample}
    context['stability'] = stable.StabilityObservation(context, witness)
    try:
        exec(compile(script, str(native) + ' [native recovery and stability fixtures]', 'exec'), context)
    finally:
        witness.stop()


if __name__ == '__main__':
    main()
