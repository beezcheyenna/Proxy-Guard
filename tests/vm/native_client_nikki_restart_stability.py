#!/usr/bin/env python3
"""Verify Nikki's outstanding native restart and authenticated monitor-off tail."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import os
from pathlib import Path
import sys

import native_client_recovery_complete as combined
import native_client_recovery_wire as flow
from native_client_restart_stability import restart_source
import native_client_stability_window as stable


def main():
    assert os.geteuid() == 0 and Path('/etc/pgvm-fixture').exists() and flow.EVIDENCE.parent.is_mount()
    assert sys.argv[1:] == ['nkt', 'nikki'] and os.getenv('PG_TEST_CHECK_MODE') == 'public'
    assert not os.getenv('PG_TEST_PUBLIC_TIMEOUT') and not os.getenv('PG_TEST_FIXTURE_HTTPS_KEY')
    release = Path('/etc/openwrt_release').read_text()
    assert "DISTRIB_ID='iStoreOS'" in release and "DISTRIB_RELEASE='24." in release
    assert combined.sha(flow.__file__) == combined.WIRE_FIXTURE_SHA
    native = Path(__file__).with_name('native_client_guard.py')
    script = restart_source(native.read_bytes())
    flow.EVIDENCE.write_text('')
    stable.CONTINUATION_LOG.unlink(missing_ok=True)
    flow.record(event='fixture', missing_stage='restart', native_script_sha256=flow.CORE_HASH,
                fixture_script_sha256=combined.sha(__file__), recovery_wire_sha256=combined.WIRE_FIXTURE_SHA,
                stability_observation_sha256=combined.sha(stable.__file__))
    witness = flow.WireRecovery()
    context = {'__name__':'__main__','__file__':str(native),'same_frame':witness,
               'stability_sample':stable.capture_sample}
    context['stability'] = stable.StabilityObservation(context,witness)
    try:
        exec(compile(script,str(native)+' [focused Nikki restart]','exec'),context)
    finally:
        witness.stop()


if __name__ == '__main__':
    main()
