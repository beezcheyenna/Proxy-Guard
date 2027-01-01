#!/usr/bin/env python3
"""Real fast-monitor and official recovery acceptance in a disconnected router VM."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os,sys,json,time,subprocess,signal,traceback,hashlib
assert os.geteuid()==0 and Path('/etc/pgvm-fixture').is_file() and Path('/etc/openwrt_release').is_file()
D=Path(sys.argv[1]);D.mkdir(parents=True);checks=[];events=[];frozen=None;original=None;result={'ok':False,'checks':checks}
def run(args,timeout=35):
 p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
 assert p.returncode==0,(args[:3],p.returncode,p.stderr[-1000:]);return p.stdout
def rpc(o,m,p=None):
 r=json.loads(run(['ubus','-t','25','call',o,m,json.dumps(p or{})],32)or'{}')
 assert r.get('ok',True)is not False,(o,m,r);return r
def status():return rpc('proxy_guard','status')
def good(v,label):
 assert v,label
 checks.append(label);(D/'progress.json').write_text(json.dumps(result,indent=2));print('PASS',label,flush=True)
def wait(pred,label,seconds=150):
 end=time.monotonic()+seconds;last={}
 while time.monotonic()<end:
  last=status()
  if pred(last):
   events.append({'label':label,'uptime':up(),'state':last});(D/'events.json').write_text(json.dumps(events,indent=2));return last
  time.sleep(.7)
 events.append({'label':'FAILED '+label,'uptime':up(),'state':last});(D/'events.json').write_text(json.dumps(events,indent=2));raise AssertionError(label)
def up():return float(Path('/proc/uptime').read_text().split()[0])
def identity(pid):
 try:
  fields=Path('/proc/'+str(pid)+'/stat').read_text().rsplit(') ',1)[1].split()
  return None if fields[0]in ['Z','X']else str(pid)+':'+fields[19]
 except (OSError,IndexError):return None
def watcher():
 pid=int(Path('/var/run/proxy-guard/fast_watch.pid').read_text())
 args=Path('/proc/'+str(pid)+'/cmdline').read_bytes().split(bytes([0]))
 assert any(x.endswith(b'/fast-watch.uc')for x in args),args
 return pid
def current_identity():
 try:return identity(watcher())
 except (OSError,ValueError,AssertionError):return None
def apply(values):
 rpc('uci','set',{'ubus_rpc_session':sid,'config':'proxy_guard','section':'main','values':values})
 r=rpc('proxy_guard','apply',{'ubus_rpc_session':sid,'confirm_flow':True})
 if r.get('confirmation_required'):
  tx=r['transaction'];end=time.monotonic()+120
  while time.monotonic()<end:
   t=rpc('proxy_guard','setup_info',{'ubus_rpc_session':sid}).get('transaction')or{}
   if t.get('id')==tx['id']and t.get('phase')=='confirming':break
   time.sleep(.5)
  else:raise AssertionError('confirmation self-check timeout')
  rpc('proxy_guard','setup_confirm',{'ubus_rpc_session':sid,'id':tx['id'],'token':tx['token']})
def thaw():
 global frozen
 if frozen and identity(frozen[0])==frozen[1]:os.kill(frozen[0],signal.SIGCONT)
 frozen=None
flow="""import socket,json,concurrent.futures,secrets
rows=[('tcp4',socket.AF_INET,socket.SOCK_STREAM,'9.9.9.9'),('udp4',socket.AF_INET,socket.SOCK_DGRAM,'9.9.9.9'),('tcp6',socket.AF_INET6,socket.SOCK_STREAM,'2001:4860:99::9'),('udp6',socket.AF_INET6,socket.SOCK_DGRAM,'2001:4860:99::9')]
def probe(row):
 name,f,k,h=row;s=socket.socket(f,k);s.settimeout(3);s.bind(('fd77:88::2'if f==socket.AF_INET6 else'10.77.0.2',0))
 try:
  token=secrets.token_bytes(16);s.connect((h,23456));s.sendall(token);return name,s.recv(32)==token
 except OSError:return name,False
 finally:s.close()
with concurrent.futures.ThreadPoolExecutor(max_workers=4)as e:print(json.dumps(dict(e.map(probe,rows))))
"""
def flow_results():
    command = ['ip', 'netns', 'exec', 'pglan', 'python3', '-c']
    if os.getenv('PG_TEST_OFFICIAL_EXPIRY_PROOF') != '1':
        raw = run(command + [flow], 15)
    else:
        # The launcher also waits for namespace entry, Python startup and
        # collection of all four workers. Each real socket still allows 3s.
        script = ('import sys,time\n'
                  'print(f"child_entered {time.monotonic():.3f}",file=sys.stderr,flush=True)\n'
                  + flow + '\nprint(f"child_finished {time.monotonic():.3f}",file=sys.stderr,flush=True)\n')
        attempt = {'started_uptime': up(), 'launcher_timeout': 35, 'socket_timeout': 3}
        try:
            child = subprocess.run(command + [script], capture_output=True, text=True, timeout=35)
            attempt.update(returncode=child.returncode, trace=child.stderr[-4096:])
            assert child.returncode == 0, (command[:3], child.returncode, child.stderr[-1000:])
            raw = child.stdout
        except subprocess.TimeoutExpired as failure:
            trace = failure.stderr or ''
            if isinstance(trace, bytes):
                trace = trace.decode(errors='replace')
            attempt.update(launcher_timed_out=True, trace=trace[-4096:])
            raise
        finally:
            attempt['finished_uptime'] = up()
            with (D / 'flow-launch.jsonl').open('a') as trace_file:
                trace_file.write(json.dumps(attempt) + '\n')
    result = json.loads(raw)
    assert set(result) == {'tcp4', 'udp4', 'tcp6', 'udp6'}, result
    return result


def flows(allowed, label):
    result = flow_results()
    good(all(value is allowed for value in result.values()), label + ' ' + json.dumps(result))


def runtime_state(name):
    path = Path('/var/run/proxy-guard') / (name + '.json')
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return {}


def sensitive_timeout(expiry=False):
    # The upstream fault stays inside the existing WAN namespace. Real
    # client TCP/UDP echo traffic is on a different port.
    table = 'pg_observation_fault'
    nft = ['ip', 'netns', 'exec', 'pgwan', 'nft']
    trace = D / 'observation.jsonl'

    def retain(event, **evidence):
        with trace.open('a') as file:
            file.write(json.dumps({'event': event, 'uptime': up(), **evidence}) + '\n')

    def inject_fault(action, previous):
        before = up()
        rules = (
            f'add table inet {table}\n'
            f'add chain inet {table} input {{ type filter hook input priority -130; policy accept; }}\n'
            f'add rule inet {table} input ip daddr 9.9.9.9 tcp dport 443 counter {action}\n'
        )
        subprocess.run(nft + ['-f', '-'], input=rules, text=True, check=True, timeout=15)
        retain('fault_inserted', action=action, before=before, prior=previous, fast=runtime_state('fast'))
        return before

    def remove_fault(action):
        run(nft + ['delete', 'table', 'inet', table], 12)
        retain('fault_removed', action=action)

    def upstream_packets(action):
        capture = json.loads(run(nft + ['-j', 'list', 'table', 'inet', table], 8))
        retain('upstream_counter', action=action, rules=capture)
        assert any(node.get('counter', {}).get('packets', 0) > 0
                   for item in capture['nftables'] for node in item.get('rule', {}).get('expr', [])), (
                       'No real TCP packet encountered the isolated upstream rule')

    def retry_start_floor(heartbeat):
        retry = heartbeat.get('retry') or {}
        return heartbeat.get('started_uptime', 0) + retry.get('initial_ms', 0) / 1000

    def first_failure(action, require_timeout, start_wire=None):
        previous = runtime_state('heartbeat')
        assert previous.get('last_ok') is True and previous.get('allowed') is True, previous
        before = inject_fault(action, previous)
        installed = up()
        try:
            deadline = time.monotonic() + 35
            while time.monotonic() < deadline:
                sample = runtime_state('heartbeat')
                if sample.get('checked_uptime', 0) > previous['checked_uptime']:
                    if sample.get('last_ok') is True:
                        previous = sample
                    elif sample.get('last_ok') is False:
                        floor = retry_start_floor(sample)
                        retain('failure', action=action, prior=previous, heartbeat=sample,
                               fault_installed_by=installed, retry_started_no_earlier_than=floor)
                        retry = sample.get('retry') or {}
                        reset_on_retry = (expiry and not require_timeout and retry.get('initial_curl') == 28
                                          and retry.get('curl_code') == sample.get('curl_code')
                                          and floor >= installed)
                        assert sample.get('started_uptime', 0) >= before or reset_on_retry, 'Unrelated in-flight failure'
                        assert (sample.get('curl_code') == 28) is require_timeout, sample
                        wire = start_wire() if start_wire else None
                        upstream_packets(action)
                        return previous, sample, wire
                time.sleep(.08)
            raise AssertionError('Injected upstream fault had no completed official observation')
        finally:
            remove_fault(action)

    def wire_window():
        started = up()
        result = flow_results()
        return started, up(), result

    def heartbeat_elements():
        capture = json.loads(run(['nft', '-j', 'list', 'set', 'inet', 'proxy_guard', 'heartbeat_ifaces'], 12))
        node = next(item['set'] for item in capture['nftables']
                    if item.get('set', {}).get('name') == 'heartbeat_ifaces')
        return node.get('elem', []), capture

    def committed_heartbeat(hb):
        written = hb.get('lease_write') or {}
        return (hb.get('allowed') is True and hb.get('last_ok') is True and not hb.get('pending')
                and isinstance(hb.get('gate_expires_uptime'), (float, int))
                and written.get('gate_expires_uptime') == hb['gate_expires_uptime']
                and written.get('expires_uptime') == hb.get('success_deadline')
                and written.get('revocation') is False)

    def expire_active_proof(trip):
        end = time.monotonic() + 30
        while time.monotonic() < end:
            anchor = runtime_state('heartbeat')
            if committed_heartbeat(anchor) and anchor['gate_expires_uptime']-up() >= 15:
                break
            time.sleep(.1)
        else:
            raise AssertionError('No fully committed starting official permit')
        gate_before, kernel_before = heartbeat_elements()
        good(gate_before, 'the original official permit exists in the real kernel set')
        inject_fault('drop', anchor)
        inserted_after = up()
        first = None
        first_witness = None
        held = None
        probe_while_held = None
        prior_key = None
        removed = None

        with ThreadPoolExecutor(max_workers=1) as traffic:
            try:
                stop = time.monotonic() + 75
                while time.monotonic() < stop:
                    tick = up()
                    hb = runtime_state('heartbeat')
                    watched = runtime_state('fast')
                    progress = runtime_state('heartbeat-progress')
                    key = (hb.get('checked_uptime'), watched.get('phase'), watched.get('holding'),
                           watched.get('trip'), progress.get('started_uptime'))
                    if key != prior_key:
                        retain('expiry_sample', heartbeat=hb, fast=watched, progress=progress)
                        prior_key = key

                    sample = hb.get('checked_uptime', 0)
                    if committed_heartbeat(hb) and sample >= anchor['checked_uptime']:
                        if sample > anchor['checked_uptime']:
                            assert not first and hb.get('started_uptime', 0) <= inserted_after, (
                                'An official result succeeded despite the isolated HTTPS blackhole', hb)
                        anchor = hb
                    retry = hb.get('retry') or {}
                    if first is None and sample > anchor['checked_uptime'] and hb.get('last_ok') is False:
                        started = hb.get('started_uptime', 0)
                        earliest_retry = retry_start_floor(hb)
                        # Transmitters already in flight can encounter the newly
                        # installed blackhole. Its timed-out retry must start
                        # after the fault was actually installed.
                        if started < inserted_after and earliest_retry < inserted_after:
                            time.sleep(.1)
                            continue
                        good(hb.get('curl_code') == 28 and retry.get('initial_curl') == 28
                             and retry.get('curl_code') == 28,
                             'a complete real official round and its quick recheck have no HTTPS result')
                        good(hb.get('allowed') is True and hb.get('phase') == 'suspect'
                             and hb.get('last_success_uptime') == anchor['last_success_uptime']
                             and hb.get('success_deadline') == anchor['success_deadline']
                             and hb.get('gate_expires_uptime') == anchor['gate_expires_uptime']
                             and hb.get('revoked_at') == anchor.get('revoked_at')
                             and watched.get('trip') == trip and not watched.get('holding'),
                             'double rc28 preserves the original expiry and open observation')
                        first = hb
                        first_witness = traffic.submit(wire_window)
                        retain('inconclusive_before_expiry', original=anchor, result=first,
                               kernel_before=kernel_before, fast=watched, fault_installed_by=inserted_after,
                               retry_started_no_earlier_than=earliest_retry)

                    if first and held is None and tick >= anchor['success_deadline'] and watched.get('holding'):
                        held = {'uptime':tick, 'heartbeat':hb, 'fast':watched, 'progress':progress}
                        retain('first_hold_after_original_expiry', **held)
                    if held:
                        if progress.get('started_uptime', 0) >= anchor['success_deadline'] and watched.get('holding'):
                            probe_while_held = progress
                            break
                        if tick - held['uptime'] >= 12:
                            break
                    time.sleep(.1)
                assert first is not None and held is not None, 'No initial timeout or real post-expiry hold'
                started, finished, before_wire = first_witness.result()
                retire_at = min(anchor['success_deadline'], anchor['gate_expires_uptime'])
                retain('wire_before_expiry', started=started, finished=finished, results=before_wire, expires=retire_at)
                good(first['checked_uptime'] <= started < finished < retire_at and all(before_wire.values()),
                     'four actual IPv4/IPv6 TCP and UDP paths still work on the unchanged old permission')
                elements, kernel_after = heartbeat_elements()
                started, finished, after_wire = wire_window()
                retain('wire_expired', started=started, finished=finished, results=after_wire, kernel=kernel_after,
                       original=anchor, fast=runtime_state('fast'), continuing_probe=probe_while_held)
                good(not elements and started >= retire_at and not any(after_wire.values()),
                     'old official gate is absent in nftables and all four real paths are blocked')
                good(all(held['fast'].get(kind) is True for kind in ('tcp', 'udp', 'dns')),
                     'actual local services are still running when the old network proof expires')
                upstream_packets('drop')
            finally:
                remove_fault('drop')
                removed = up()

        proof = wait(lambda state: state.get('enforcement') == 'allowing'
                     and (state.get('fast_watch') or {}).get('phase') == 'sensitive'
                     and (state.get('heartbeat') or {}).get('last_ok') is True
                     and (state.get('heartbeat') or {}).get('started_uptime', 0) >= removed
                     and (state.get('heartbeat') or {}).get('last_success_uptime', 0) > anchor['last_success_uptime'],
                     'restored TLS produces fresh proof before real client release', 115)
        flows(True, 'all four forwarding paths work after a new TLS proof')
        retain('fresh_after_expiry', original=anchor, removed_uptime=removed, status=proof, fast=runtime_state('fast'))
        return held,probe_while_held

    initial = wait(lambda state: state.get('enforcement') == 'allowing'
                   and (state.get('fast_watch') or {}).get('phase') == 'sensitive'
                   and (not expiry or (state.get('fast_watch') or {}).get('stable_elapsed', 60) < 20)
                   and (state.get('heartbeat') or {}).get('last_ok') is True,
                   'native proxy allows traffic during actual sensitive observation', 180)
    flows(True, 'all four real forwarding paths work before the isolated fault')
    fast = runtime_state('fast')
    trip = fast['trip']
    assert fast['phase'] == 'sensitive' and fast['holding'] is False, fast
    retain('initial', fast=fast, status=initial)

    expired = None
    if expiry:
        expired = expire_active_proof(trip)
        trip_after_recovery = runtime_state('fast')['trip']
    else:
        trip_after_recovery = trip

    if not expiry:
        # Start measuring when the real timeout is published. Waiting for the
        # fast watcher before opening sockets can let a newer success intervene.
        with ThreadPoolExecutor(max_workers=1) as traffic:
            previous, timeout, witness = first_failure(
                'drop', require_timeout=True, start_wire=lambda: traffic.submit(wire_window)
            )
            restored_at = up()
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                fast = runtime_state('fast')
                if fast.get('trip') != trip or fast.get('heartbeat_seen', 0) >= timeout['checked_uptime']:
                    break
                time.sleep(.08)
            else:
                raise AssertionError('Fast monitor did not consume the timed-out round')
            started, finished, wire = witness.result()
        latest = runtime_state('heartbeat')
        retain('timeout_wire', started=started, finished=finished, fast=fast, wire=wire,
               prior=previous, timeout=timeout, latest=latest, upstream_removed_by=restored_at)

        retry = timeout.get('retry') or {}
        good(retry.get('initial_curl') == 28 and retry.get('curl_code') == 28,
             'one actual official round and its same-SOCKS retry both timed out')
        good(timeout.get('allowed') is True and timeout.get('phase') == 'suspect'
             and timeout['last_success_uptime'] == previous['last_success_uptime']
             and timeout['success_deadline'] == previous['success_deadline'],
             'the unresolved round preserves the original successful evidence and expiry')
        good(fast.get('trip') == trip and fast.get('phase') == 'sensitive'
             and fast.get('holding') is False,
             'the fast monitor consumes the timeout without starting another hold')
        good(all(wire.values()) and timeout['checked_uptime'] <= started < finished < previous['success_deadline'],
             'real IPv4/IPv6 TCP/UDP remains usable on the original permit after the timeout')
        good(latest.get('checked_uptime', 0) <= timeout['checked_uptime']
             or latest.get('checked_uptime', 0) >= finished,
             'wire sample completes before a subsequent probe provides new evidence')

        resumed = wait(lambda state: state.get('enforcement') == 'allowing'
                       and (state.get('heartbeat') or {}).get('last_ok') is True
                       and (state.get('heartbeat') or {}).get('checked_uptime', 0) > timeout['checked_uptime'],
                       'a fresh official response after upstream restoration renews protection', 45)
        new = resumed['heartbeat']
        good(new['started_uptime'] >= restored_at and new['expires_uptime'] > previous['success_deadline']
             and runtime_state('fast')['trip'] == trip,
             'fresh evidence starts after removing the fault and preserves the observation episode')
        flows(True, 'all four forwarding paths remain live after the new proof')

    prior_confirmed, confirmed, _ = first_failure('reject with tcp reset', require_timeout=False)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        fast = runtime_state('fast')
        if fast.get('trip', 0) > trip_after_recovery and fast.get('holding') and fast.get('phase') == 'delay':
            break
        time.sleep(.08)
    else:
        raise AssertionError('Fast monitor did not re-enter its configured hold')
    retain('confirmed_rehold', prior=prior_confirmed, heartbeat=confirmed, fast=fast)
    good(confirmed['allowed'] is False and confirmed['phase'] == 'blocked'
         and fast['delay_until'] > up(), 'a confirmed native HTTPS failure re-enters the configured hold')
    flows(False, 'the confirmed failure closes real IPv4/IPv6 TCP/UDP paths')
    if expired:
        good(confirmed['checked_uptime'] < prior_confirmed['success_deadline'],
             'the confirmed TCP reset revokes an official proof before its original expiry')
        held, continuing = expired
        expired_fast = held['fast']
        good(expired_fast.get('phase') == 'sensitive' and expired_fast.get('holding') is True
             and not expired_fast.get('wait_remaining') and expired_fast.get('delay_until') is None
             and expired_fast.get('trip') == trip and continuing,
             'old proof expiry alone leaves traffic held while the next verification starts with zero added wait')


def recovery_timeout():
 """One inconclusive real SOCKS HTTPS round while the service gate is closed."""
 nft=['ip','netns','exec','pgwan','nft']
 previous=runtime_state('fast')
 stopped=frozen
 assert stopped and stopped[1] and current_identity()==stopped[1]
 rules="""add table inet pg_recovery_timeout
add chain inet pg_recovery_timeout input { type filter hook input priority -130; policy accept; }
add rule inet pg_recovery_timeout input ip daddr 9.9.9.9 tcp dport 443 counter drop
"""
 subprocess.run(nft+['-f','-'],input=rules,text=True,check=True,timeout=15)
 try:
  thaw()
  end=time.monotonic()+80
  trip=None;last=None;snapshots=[];deadline=None;timeout_round=None
  while time.monotonic()<end:
   fast=runtime_state('fast');hb=runtime_state('heartbeat');status=runtime_state('status')
   main={k:status.get(k) for k in ('last_https_uptime','last_probe','last_probe_ok','last_probe_inconclusive')}
   record={'up':up(),'fast':fast,'heartbeat':hb,'main':main}
   sample=(fast.get('trip'),fast.get('phase'),hb.get('checked_uptime'),main['last_probe'],
           fast.get('heartbeat_seen'),fast.get('probe_seen'))
   if sample!=last:
    snapshots.append(record)
    last=sample
    (D/'requalification-timeout.json').write_text(json.dumps(snapshots,indent=2))
   if fast.get('trip',0)>previous.get('trip',0) and trip is None:
    # A resumed watcher can observe the expired network permit on its
    # first tick. Verify the same process and the new hold directly.
    trip=fast['trip'];deadline=fast.get('delay_until')
    assert trip==previous['trip']+1 and fast.get('cause') in ('interruption','watchdog'),fast
    assert current_identity()==stopped[1] and fast['generation']==previous['generation']
    assert fast['holding'] and fast['phase']=='delay' and fast['all_up'] and not fast['stale'],fast
    assert deadline==fast['episode']['started_uptime']+15 and fast['probe_after']==deadline,fast
   if trip is not None and fast.get('trip',0)>trip:
    raise AssertionError(('new hold during unresolved qualification',record))
   if timeout_round is None and trip is not None and hb.get('fast_trip')==trip and (
       hb.get('curl_code')==28 and hb.get('started_uptime',0)>=deadline and
       fast.get('heartbeat_seen',0)>=hb['checked_uptime']):
    assert hb['allowed'] is False and fast['holding'] and not hb.get('http_code'),record
    timeout_round=hb['checked_uptime']
   if timeout_round is not None and (main['last_https_uptime'] or 0)>=timeout_round and (
       main['last_probe_ok'] is False and fast.get('probe_seen',0)>=(main['last_probe'] or 0)):
    good(fast['phase']=='sensitive' and fast['holding'] and fast['trip']==trip,
         'both observations of the actual official timeout keep traffic blocked and continue qualification')
    break
   time.sleep(.2)
  else:raise AssertionError(('no fast watcher observation of the real post-delay timeout',last))
  (D/'requalification-upstream-rules.json').write_text(run(nft+['-j','list','table','inet','pg_recovery_timeout'],15))
  flows(False,'unanswered official HTTPS does not release any dual-stack transport')
 finally:
  run(nft+['delete','table','inet','pg_recovery_timeout'],15)
try:
 manifest=json.loads(Path('/tmp/pg-final-runtime-manifest.json').read_text())
 good(all(hashlib.sha256(Path(p).read_bytes()).hexdigest()==h for p,h in manifest['files'].items()),'actual candidate payload matches manifest')
 sid=rpc('session','login',{'username':'root','password':'','timeout':3600})['ubus_rpc_session']
 original=rpc('uci','get',{'config':'proxy_guard','section':'main'})['values'];original={k:v for k,v in original.items()if not k.startswith('.')}
 (D/'original-config.json').write_text(json.dumps(original,indent=2))
 observe=os.getenv('PG_TEST_OFFICIAL_OBSERVATION_PROOF')=='1'
 expiry=os.getenv('PG_TEST_OFFICIAL_EXPIRY_PROOF')=='1'
 assert not (observe and expiry)
 configuration={'enabled':'1','mode':'guard','check_mode':'public','proxy_client':'passwall',
        'self_heal':'0','passwall_watch':'1','client_auto_ports':'1','boot_guard':'1','startup_grace':'0',
        'public_hb_timeout':'3','public_hb_interval':'4','fast_wait_enabled':'1','fast_wait_seconds':'15',
        'fast_stable_enabled':'1','fast_stable_seconds':'60','interfaces':['br-lan'],
        'sources4':['10.77.0.2/32'],'local4':['10.77.0.0/24'],'ipv6_protect':'1',
        'sources6':['fd77:88::2/128'],'local6':['fd77:88::/64']}
 if observe:
  configuration.update({
      'passwall_log_watch':'0', 'public_hb_interval':'25',
      'public_hb_sensitive_interval':'5', 'public_hb_fail':'3',
      'public_hb_recover':'1', 'exit_check':'1', 'exit_provider':'public',
      'expected_exit4':'9.9.9.9',
  })
 if expiry:
  configuration.update({
      'passwall_log_watch':'0', 'public_hb_interval':'10',
      'public_hb_sensitive_interval':'4', 'public_hb_fail':'10',
      'public_hb_recover':'1', 'exit_check':'1', 'exit_provider':'public',
      'expected_exit4':'9.9.9.9',
  })
  (D/'expiry-config.json').write_text(json.dumps(configuration,indent=2))
 apply(configuration)
 if observe or expiry:
  sensitive_timeout(expiry=expiry)
 else:
  wait(lambda s:s.get('enforcement')=='allowing'and(s.get('fast_watch')or{}).get('phase')=='normal','normal monitored baseline',200)
  flows(True,'normal baseline has all four paths')
  # Loss of the observer invalidates the whole session, including the time
  # of the previous probe. Verify the reset and independently count new TLS
  # connections at the fixture instead of requiring stale evidence to remain.
  nft=['ip','netns','exec','pgwan','nft']
  rules=('add table inet pg_freeze_count\n'
         'add chain inet pg_freeze_count input { type filter hook input priority -130; policy accept; }\n'
         'add rule inet pg_freeze_count input ip daddr 9.9.9.9 tcp dport 443 tcp flags & (syn | ack) == syn counter\n')
  subprocess.run(nft+['-f','-'],input=rules,text=True,check=True,timeout=12)
  def tls_connections():
   table=json.loads(run(nft+['-j','list','table','inet','pg_freeze_count'],10))
   packets=[e['counter']['packets'] for v in table['nftables'] for e in v.get('rule',{}).get('expr',[]) if 'counter' in e]
   assert len(packets)==1,table
   return packets[0]
  try:
   end=time.monotonic()+18
   while not tls_connections() and time.monotonic()<end:time.sleep(.25)
   good(tls_connections()>0,'the independent WAN counter observes real official TLS requests')
   pid=watcher();frozen=(pid,identity(pid));started=up();os.kill(pid,signal.SIGSTOP)
   wait(lambda s:s.get('enforcement')=='blocked','stale fast watcher closes the kernel gate',60)
   time.sleep(max(0,started+4.5-up()))
   initial=tls_connections()
   observations=[]
   for i in range(13):
    if i:time.sleep(.5)
    raw=runtime_state('status')
    observations.append({k:raw.get(k) for k in ('native_session','probe_started','last_probe','probe_running','blocked','evidence','updated_uptime')})
   final=tls_connections()
   (D/'frozen-probes.json').write_text(json.dumps(dict(start=started,before=initial,after=final,observations=observations)))
   good(identity(pid)==frozen[1],'self-heal disabled leaves the frozen watcher identity unchanged')
   good(initial==final and all(m['probe_started'] is None and m['last_probe']==0 and
       m['native_session'] is None and m['evidence'] is None and m['blocked'] is True and
       m['probe_running'] is False for m in observations),
       'lost session clears the prior proof and no new probes start after monitor freshness expires')
  finally:
   run(nft+['delete','table','inet','pg_freeze_count'],12)
  flows(False,'a stalled fast watcher blocks IPv4/IPv6 TCP/UDP')
  if os.getenv('PG_TEST_OFFICIAL_RECOVERY_PROOF')=='1':
   recovery_timeout()
  else:
   thaw()
  s=wait(lambda s:s.get('enforcement')=='allowing'and(s.get('fast_watch')or{}).get('phase')=='sensitive','resumed watcher requires fresh successful probes',100)
  good((s.get('fast_watch')or{}).get('stable_elapsed',0)<60,'resumed watcher releases during sensitive observation')
  flows(True,'fresh probes restore all four paths after SIGCONT')
  wait(lambda s:s.get('enforcement')=='allowing'and(s.get('fast_watch')or{}).get('phase')=='normal','resumed watcher completes uninterrupted observation',140)
  old=current_identity();assert old;os.kill(watcher(),signal.SIGKILL)
  end=time.monotonic()+45
  while time.monotonic()<end:
   ident=current_identity()
   if ident and ident!=old:break
   time.sleep(.4)
  else:raise AssertionError('procd failed to replace killed fast watcher')
  good(ident!=old,'procd replaces a killed fast watcher without manual service refresh')
  wait(lambda s:s.get('enforcement')=='blocked','replacement watcher revokes the old permission',25)
  flows(False,'watcher replacement blocks all four paths before new confirmation')
  wait(lambda s:s.get('enforcement')=='allowing'and(s.get('fast_watch')or{}).get('phase')=='sensitive','new watcher verifies actual proxy before release',110)
  flows(True,'all four paths recover after watcher replacement')
  wait(lambda s:s.get('enforcement')=='allowing'and(s.get('fast_watch')or{}).get('phase')=='normal','new watcher completes sixty-second observation',140)
 result['ok']=True
except Exception:result['error']=traceback.format_exc();print(result['error'],flush=True)
finally:
 thaw()
 if original is not None:
  try:
   current=rpc('uci','get',{'config':'proxy_guard','section':'main'})['values']
   for key in current:
    if not key.startswith('.')and key not in original:rpc('uci','delete',{'ubus_rpc_session':sid,'config':'proxy_guard','section':'main','option':key})
   apply(original)
   actual=rpc('uci','get',{'config':'proxy_guard','section':'main'})['values']
   assert {k:v for k,v in actual.items()if not k.startswith('.')}==original
   result['original_configuration_restored']=True
  except Exception:result['ok']=False;result['cleanup_error']=traceback.format_exc()
 result['finished']=time.time();(D/'complete.json').write_text(json.dumps(result,indent=2))
raise SystemExit(0 if result['ok'] else 1)
