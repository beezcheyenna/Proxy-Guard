#!/usr/bin/env python3
"""Correlate existing UDP recovery with native listener identities and live gate writes."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import threading
import time

from native_client_recovery_wire import CORE_HASH, FLOW, snapshot

EVIDENCE = Path('/mnt/pg-evidence/existing-udp-recovery.jsonl')
FAST = Path('/var/run/proxy-guard/fast.json')
FIELDS = ('updated_uptime', 'phase', 'holding', 'cause', 'notice', 'all_up', 'tcp', 'udp', 'dns',
          'identities', 'required', 'generation', 'trip', 'probe_seen', 'heartbeat_seen', 'lease_write',
          'gate_pending', 'log_pending', 'stale', 'episode')


def present_listeners(ports):
    result = []
    for socket_table in ('tcp', 'tcp6', 'udp', 'udp6'):
        for raw in Path('/proc/net', socket_table).read_text().splitlines()[1:]:
            fields = raw.split()
            address, port = fields[1].rsplit(':', 1)
            if int(port, 16) in ports and fields[3] == ('0A' if socket_table.startswith('tcp') else '07'):
                result.append({'protocol': socket_table[:3], 'family': 6 if socket_table.endswith('6') else 4,
                               'address_hex': address, 'port': int(port,16), 'inode': fields[9]})
    return result


def socket_owners(pid, inodes):
    process = Path('/proc', str(pid))
    try:
        fields = (process / 'stat').read_text().rsplit(') ', 1)[1].split()
        executable = str((process / 'exe').readlink())
        found = []
        for link in (process / 'fd').iterdir():
            try:
                value = str(link.readlink())
            except OSError:
                continue
            if value.startswith('socket:[') and value[8:-1] in inodes:
                found.append(value[8:-1])
        return {'pid': pid, 'start_ticks': fields[19], 'state': fields[0],
                'executable': executable, 'listener_inodes': sorted(found)}
    except (OSError, IndexError):
        return {'pid': pid, 'unavailable': True}


class RecoveryWatch:
    def __init__(self):
        self.writer = threading.Lock()
        self.done = threading.Event()
        self.worker = None
        self.gates = None
        self.profile = {}
        self.previous = None
        self.owners = set()
        self.old = None
        self.inflight = False

    def record(self, event, **fields):
        with self.writer, EVIDENCE.open('a') as output:
            output.write(json.dumps({'event': event, 'uptime': time.monotonic(), **fields}) + '\n')

    def listener_probe(self, fast):
        started = time.monotonic()
        identity = fast.get('identities') or {}
        for owner in identity.values():
            self.owners.update(int(pid) for pid in re.findall(r'/proc/([0-9]+)', owner))
        ports = {int(endpoint['port']) for items in self.profile.values() for endpoint in items if 'port' in endpoint}
        try:
            listeners = present_listeners(ports)
            inodes = {listener['inode'] for listener in listeners}
            owners = [socket_owners(pid, inodes) for pid in sorted(self.owners)]
        except (OSError, ValueError, IndexError) as error:
            self.record('listener-read-error', started=started, detail=str(error))
            return
        self.record('listeners', started=started, finished=time.monotonic(), roles=self.profile,
                    sockets=listeners, owners=owners, fast_trip=fast.get('trip'),
                    fast_updated_uptime=fast.get('updated_uptime'))

    def monitor(self):
        previous_raw = None
        while not self.done.wait(.04):
            try:
                raw = FAST.read_bytes()
                if raw != previous_raw:
                    parsed = json.loads(raw)
                    previous_raw = raw
                    state = {key: parsed.get(key) for key in FIELDS}
                    self.record('fast-publication', state=state)
                    selection = {key: state[key] for key in ('trip','holding','tcp','udp','dns','identities')}
                    if selection != self.previous:
                        self.previous = selection
                        self.listener_probe(state)
            except (OSError, ValueError):
                pass
            if self.old and not self.inflight:
                try:
                    pid, since = self.old
                    rows = [json.loads(line) for line in FLOW.read_text().splitlines(keepends=True)
                            if line.endswith('\n')]
                    started = [row for row in rows if row.get('pid') == pid and row['uptime'] >= since
                               and row['event'] == 'sending' and row['name'] in ('udp4','udp6')]
                    if started:
                        self.inflight = True
                        self.queue_gate('existing-sockets-on-wire')
                except (OSError, ValueError):
                    pass

    def queue_gate(self, stage):
        queued = time.monotonic()
        def capture():
            self.record('gate', stage=stage, queued=queued, sample=snapshot())
        self.gates.submit(capture)

    def arm(self, profile):
        self.profile = profile['checks']
        self.record('observer-started', client=profile['client'], roles=self.profile)
        self.gates = ThreadPoolExecutor(max_workers=1)
        self.worker = threading.Thread(target=self.monitor, daemon=True)
        self.worker.start()

    def new_sockets(self, live):
        self.record('new-sockets-start', live=live)
        self.queue_gate('new-sockets-before')

    def existing_sockets(self, pid):
        self.old = pid, time.monotonic()
        self.record('existing-sockets-start', pid=pid)
        self.queue_gate('existing-sockets-before')

    def existing_results(self, reply):
        self.record('existing-sockets-result', result=reply)
        self.queue_gate('existing-sockets-after')
        self.done.set()

    def close(self):
        self.done.set()
        if self.worker:
            self.worker.join(timeout=8)
        if self.gates:
            self.gates.shutdown(wait=True)


def watched_source(original):
    assert hashlib.sha256(original).hexdigest() == CORE_HASH
    code = original.decode()
    replacements = (
        (" outage(False)\n s=wait_for_initial_recovery()\n fresh(True,'new TCP/UDP IPv4/IPv6 connections work after release')",
         " recovery_watch.arm(profile)\n outage(False)\n s=wait_for_initial_recovery()\n recovery_watch.new_sockets(s)\n"
         " fresh(True,'new TCP/UDP IPv4/IPv6 connections work after release')"),
        (" flow.stdin.write('check\\n');flow.stdin.flush();old_reply=json.loads(flow.stdout.readline())",
         " recovery_watch.existing_sockets(flow.pid)\n"
         " flow.stdin.write('check\\n');flow.stdin.flush();old_reply=json.loads(flow.stdout.readline())\n"
         " recovery_watch.existing_results(old_reply)"),
    )
    for old,new in replacements:
        assert code.count(old) == 1
        code = code.replace(old,new)
    return code


def main():
    assert os.geteuid()==0 and Path('/etc/pgvm-fixture').exists() and EVIDENCE.parent.is_mount()
    assert sys.argv[1:]==['p2s','passwall2'] and os.getenv('PG_TEST_CHECK_MODE')=='public'
    assert not os.getenv('PG_TEST_PUBLIC_TIMEOUT') and not os.getenv('PG_TEST_FIXTURE_HTTPS_KEY')
    native=Path(__file__).with_name('native_client_guard.py')
    code=watched_source(native.read_bytes())
    EVIDENCE.write_text('')
    watch=RecoveryWatch()
    watch.record('fixture', native_script_sha256=CORE_HASH,
                 fixture_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    try:
        exec(compile(code,str(native)+' [existing UDP recovery observation]','exec'),
             {'__name__':'__main__','__file__':str(native),'recovery_watch':watch})
    finally:
        watch.close()


if __name__=='__main__':
    main()
