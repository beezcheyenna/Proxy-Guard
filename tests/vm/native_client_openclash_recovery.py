#!/usr/bin/env python3
"""Witness the remaining OpenClash recovery stages in fresh native guests."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import json
import os
from pathlib import Path
import sys
import time

import native_client_recovery_complete as combined
import native_client_recovery_wire as flow
import native_client_restart_stability as restart
import native_client_sensitive_restart_stability as sensitive
import native_client_stability_window as stable
from native_client_udp_reopen_watch import RecoveryWatch

RESTART_EVIDENCE = Path('/mnt/pg-evidence/openclash-native-restart.jsonl')


class RestartWatch(RecoveryWatch):
    def record(self, event, **fields):
        with self.writer, RESTART_EVIDENCE.open('a') as output:
            output.write(json.dumps({'event': event, 'uptime': time.monotonic(), **fields}) + '\n')

    def listener_probe(self, fast):
        super().listener_probe(fast)
        tunnels = {}
        for endpoints in self.profile.values():
            for endpoint in endpoints:
                name = endpoint.get('tun')
                if not name:
                    continue
                interface = Path('/sys/class/net', name)
                row = {}
                for attr in ('ifindex', 'flags', 'operstate'):
                    try:
                        row[attr] = (interface / attr).read_text().strip()
                    except OSError:
                        row[attr] = None
                tunnels[name] = row
        self.record('configured-tunnel-interfaces', tunnels=tunnels, trip=fast.get('trip'),
                    published_uptime=fast.get('updated_uptime'))

    def start_recovery(self, profile):
        self.arm(profile)
        self.queue_gate('before-openclash-start')

    def service_start_returned(self):
        self.queue_gate('after-openclash-start')

    def settled(self):
        self.queue_gate('openclash-restart-verified')
        self.done.set()


def targeted_source(original, missing_stage, observe_restart):
    script = sensitive.focused_source(original) if missing_stage == 'sensitive' else restart.restart_source(original)
    if not observe_restart:
        return script
    replacements = (
        (" restarted_at = time.monotonic()\n run('/etc/init.d/'+client,'start',timeout=240)\n same_frame.beginning('restart',120)",
         " restart_watch.start_recovery(profile)\n restarted_at = time.monotonic()\n"
         " run('/etc/init.d/'+client,'start',timeout=240)\n restart_watch.service_start_returned()\n same_frame.beginning('restart',120)"),
        (" reply=same_frame.check('restart',s)", " reply=same_frame.check('restart',s)\n restart_watch.settled()")
    )
    for old, new in replacements:
        assert script.count(old) == 1
        script = script.replace(old, new)
    return script


def main():
    assert os.geteuid() == 0 and Path('/etc/pgvm-fixture').exists() and flow.EVIDENCE.parent.is_mount()
    case, client = sys.argv[1:]
    assert client == 'openclash' and case in ('ocr', 'oct')
    assert os.getenv('PG_TEST_CHECK_MODE') == 'public'
    assert not os.getenv('PG_TEST_PUBLIC_TIMEOUT') and not os.getenv('PG_TEST_FIXTURE_HTTPS_KEY')
    release = Path('/etc/openwrt_release').read_text()
    assert "DISTRIB_RELEASE='24." in release
    im = "DISTRIB_ID='ImmortalWrt'" in release
    assert im or case == 'oct' and "DISTRIB_ID='iStoreOS'" in release
    missing = 'sensitive' if im and case == 'oct' else 'restart'
    observe_restart = im and case == 'ocr'
    native = Path(__file__).with_name('native_client_guard.py')
    assert combined.sha(flow.__file__) == combined.WIRE_FIXTURE_SHA
    script = targeted_source(native.read_bytes(), missing, observe_restart)
    flow.EVIDENCE.write_text('')
    stable.CONTINUATION_LOG.unlink(missing_ok=True)
    RESTART_EVIDENCE.unlink(missing_ok=True)
    flow.record(event='fixture', missing_stage=missing, observe_restart=observe_restart,
                native_script_sha256=flow.CORE_HASH, fixture_script_sha256=combined.sha(__file__),
                recovery_wire_sha256=combined.WIRE_FIXTURE_SHA, stability_observation_sha256=combined.sha(stable.__file__))
    flow_witness = flow.WireRecovery()
    restart_witness = RestartWatch()
    context = {'__name__':'__main__','__file__':str(native),'same_frame':flow_witness,
               'restart_watch':restart_witness,'stability_sample':stable.capture_sample}
    context['stability'] = stable.StabilityObservation(context, flow_witness)
    try:
        exec(compile(script, str(native) + ' [focused OpenClash recovery]', 'exec'), context)
    finally:
        flow_witness.stop()
        restart_witness.close()


if __name__ == '__main__':
    main()
