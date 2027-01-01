#!/usr/bin/env python3
"""Cover the sensitive fault and native restart after an observed real opening."""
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

SCOPE = 'sensitive-fault-and-native-restart'
CLIENTS = {'pwx': 'passwall', 'pws': 'passwall', 'p2x': 'passwall2', 'ocr': 'openclash'}


def focused_source(original):
    script = combined.witnessed_source(original)
    early_fault = " same_frame.prepare(child_code)\n outage(True)\n auth="
    assert script.count(early_fault) == 1
    script = script.replace(early_fault, ' auth=')
    earlier = script.index(" ok(True,'actual runtime rules are explicitly confirmed while the proxy is unavailable')")
    boundary = script.index(" before_failure_probe=s.get('last_probe_at',0)", earlier)
    prerequisite = """
 ok(True,'authenticated programming and confirmation establish the native test configuration')
 s=wait(lambda s:s.get('enforcement')=='allowing' and s.get('permit',{}).get('verified') is True
        and s.get('check_mode')=='public' and s.get('fast_watch',{}).get('phase')=='sensitive',
        'verified actual official sensitive opening before the directed outage',120)
 fresh(True,'new TCP/UDP IPv4/IPv6 pass under the verified opening before the directed outage')
"""
    script = script[:earlier] + prerequisite + script[boundary:]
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
    field = "'stability_observation':stability.outcomes"
    assert script.count(field) == 2
    return script.replace(field, field + f",'coverage_scope':{SCOPE!r}")


def main():
    assert os.geteuid() == 0 and Path('/etc/pgvm-fixture').exists() and flow.EVIDENCE.parent.is_mount()
    case, client = sys.argv[1:]
    assert CLIENTS[case] == client and os.getenv('PG_TEST_CHECK_MODE') == 'public'
    assert not os.getenv('PG_TEST_PUBLIC_TIMEOUT') and not os.getenv('PG_TEST_FIXTURE_HTTPS_KEY')
    assert combined.sha(flow.__file__) == combined.WIRE_FIXTURE_SHA
    native = Path(__file__).with_name('native_client_guard.py')
    code = focused_source(native.read_bytes())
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
        exec(compile(code, str(native) + ' [focused sensitive fault and native restart]', 'exec'), context)
    finally:
        witness.stop()


if __name__ == '__main__':
    main()
