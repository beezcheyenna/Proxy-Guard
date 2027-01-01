#!/usr/bin/env python3
"""Witness the original stop/restart and stable observation on an isolated native client."""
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
import native_client_stability_window as stable

SCOPE = 'native-client-restart-stability'


def restart_source(original):
    script = combined.witnessed_source(original)
    first = script.index(" before_failure_probe=s.get('last_probe_at',0)")
    last = script.index(" public=json.dumps(s)+run('ubus','call','proxy_guard','logs','{}').stdout", first)
    prerequisites = """
 s=wait(lambda s:s.get('enforcement')=='allowing' and s.get('permit',{}).get('verified') is True
        and s.get('fast_watch',{}).get('phase')=='normal' and s['fast_watch'].get('stable_elapsed',0)>=60,
        'verified native normal operation before testing an actual service restart',135)
"""
    script = script[:first] + prerequisites + script[last:]
    replacements = (
        (" restarted_at = time.monotonic()\n run('/etc/init.d/'+client,'start',timeout=240)",
         " same_frame.prepare(child_code)\n restarted_at = time.monotonic()\n"
         " run('/etc/init.d/'+client,'start',timeout=240)\n same_frame.beginning('restart',120)"),
        (" fresh(True,'native client restart restores TCP/UDP IPv4/IPv6 forwarding')",
         " reply=same_frame.check('restart',s)\n"
         " ok(all(v is True for v in reply.values()),'native client restart restores TCP/UDP IPv4/IPv6 forwarding '+json.dumps(reply))"),
    )
    for old, new in replacements:
        assert script.count(old) == 1
        script = script.replace(old, new)
    stamp = "'stability_observation':stability.outcomes"
    assert script.count(stamp) == 2
    return script.replace(stamp, stamp + f",'coverage_scope':{SCOPE!r}")


def main():
    assert os.geteuid() == 0 and Path('/etc/pgvm-fixture').exists() and flow.EVIDENCE.parent.is_mount()
    assert sys.argv[1:] == ['pwxr', 'passwall'] and os.getenv('PG_TEST_CHECK_MODE') == 'public'
    assert not os.getenv('PG_TEST_PUBLIC_TIMEOUT') and not os.getenv('PG_TEST_FIXTURE_HTTPS_KEY')
    assert combined.sha(flow.__file__) == combined.WIRE_FIXTURE_SHA
    assert "DISTRIB_ID='ImmortalWrt'" in Path('/etc/openwrt_release').read_text()
    native = Path(__file__).with_name('native_client_guard.py')
    script = restart_source(native.read_bytes())
    flow.EVIDENCE.write_text('')
    stable.CONTINUATION_LOG.unlink(missing_ok=True)
    flow.record(event='fixture', coverage_scope=SCOPE, native_script_sha256=flow.CORE_HASH,
                fixture_script_sha256=combined.sha(__file__), recovery_wire_sha256=combined.WIRE_FIXTURE_SHA,
                stability_observation_sha256=combined.sha(stable.__file__))
    witness = flow.WireRecovery()
    context = {'__name__': '__main__', '__file__': str(native), 'same_frame': witness,
               'stability_sample': stable.capture_sample}
    context['stability'] = stable.StabilityObservation(context, witness)
    try:
        exec(compile(script, str(native) + ' [focused native service restart]', 'exec'), context)
    finally:
        witness.stop()


if __name__ == '__main__':
    main()
