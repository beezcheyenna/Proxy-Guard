#!/usr/bin/env python3
"""Observe two explicit three-second controls for the original native restart checks."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import json
import os
from pathlib import Path
import sys

import native_client_recovery_complete as combined
import native_client_recovery_wire as flow
from native_client_restart_stability import SCOPE, restart_source
import native_client_stability_window as stable

CONTROL = 'native-restart-three-second-control'
CASES = {('oct','openclash'):'ImmortalWrt', ('nkt','nikki'):'iStoreOS'}


def control_source(original):
    script = restart_source(original)
    anchor = "\n rpc('proxy_guard','setup_confirm',{'ubus_rpc_session':sid,'id':tx['id'],'token':tx['token']})"
    assert script.count(anchor) == 1
    insert = """
 actual_timeout = run('uci','-q','get','proxy_guard.main.public_hb_timeout').stdout.strip()
 assert actual_timeout == '3', 'The isolated positive-control timeout must be committed as three seconds'
 Path('/mnt/pg-evidence/official-control-settings.json').write_text(json.dumps({
     'scope':'native-restart-three-second-control','official_probe_timeout_seconds':int(actual_timeout),
     'certificate_fixture':'default RSA','case':case,'client':client}))
"""
    script = script.replace(anchor,anchor+insert)
    assert script.count(f"'coverage_scope':{SCOPE!r}")==2
    return script.replace(f"'coverage_scope':{SCOPE!r}",f"'coverage_scope':{CONTROL!r}")


def main():
    assert os.geteuid()==0 and Path('/etc/pgvm-fixture').exists() and flow.EVIDENCE.parent.is_mount()
    release=Path('/etc/openwrt_release').read_text()
    distribution=CASES[tuple(sys.argv[1:])]
    assert f"DISTRIB_ID='{distribution}'" in release and "DISTRIB_RELEASE='24." in release
    assert os.getenv('PG_TEST_CHECK_MODE')=='public' and os.getenv('PG_TEST_PUBLIC_TIMEOUT')=='3'
    assert not os.getenv('PG_TEST_FIXTURE_HTTPS_KEY')
    assert combined.sha(flow.__file__)==combined.WIRE_FIXTURE_SHA
    native=Path(__file__).with_name('native_client_guard.py')
    script=control_source(native.read_bytes())
    flow.EVIDENCE.write_text('')
    stable.CONTINUATION_LOG.unlink(missing_ok=True)
    flow.record(event='fixture',control=CONTROL,official_probe_timeout_seconds=3,
                fixture_script_sha256=combined.sha(__file__),native_script_sha256=flow.CORE_HASH)
    witness=flow.WireRecovery()
    context={'__name__':'__main__','__file__':str(native),'same_frame':witness,'stability_sample':stable.capture_sample}
    context['stability']=stable.StabilityObservation(context,witness)
    try:
        exec(compile(script,str(native)+' [native restart three-second control]','exec'),context)
    finally:
        witness.stop()


if __name__=='__main__':
    main()
