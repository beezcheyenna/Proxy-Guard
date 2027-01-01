if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v11'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

issues={r['job']:r for r in csvs('cases') if r['passed']!='True'}
assert set(issues)=={'peerDrained/001','compat/031','ocrAlternate/000','socksAlt/000','superviseTrace/000','trojanPinned/000','endurance/004','boundary/006','delayControl/000','delayControl/001','wireProtocols/010','life/022','lifeRepeat/000','optEdges/019'},set(issues)
missing='peerDrained/001'
s=read(dest/'delayed-replies.json')
assert len(s)==3 and {v['job']for v in s}=={missing,'socksAlt/000'} and all(v['drop_counter_delta']==0 and v['late_frame_recorded'] and v['next_order_passed'] for v in s)
raw=next(m for r,e,m in campaign('peerDrained',False) if r['job']==missing)
keys=['server','transport','tester_sha256','workload','pace','combo','fw','mode','base','packet_tools']
base=P(raw['base'])
assert base==w/'vm/v11/prepared/ow25-guard.qcow2' and sha(base)==read(base.with_suffix('.json'))['sha256']
links=[]
for r,e,m in campaign('peerRepeat'):
 assert all(raw[k]==m[k] for k in keys),[k for k in keys if raw[k]!=m[k]]
 assert m['server']=='sing-box' and m['workload']=='track' and m['pace']==1 and m['transport']=='socks'
 proof=next(q for q in csvs('wire-complete') if q['job']==r['job'])
 assert proof['errors']=='0' and proof['requests']==proof['both_sides']
 links.append(r['job'])
assert len(links)==3
oc=read(dest/'openclash-observation.json')
assert oc['initial']['job']=='compat/031' and len(oc['checks'])==3
mapping={'compat/031':dict(type='single UDP deadline',finding='One IPv4 UDP timeout after disabling service monitoring. The client logged the request while enforcement was allowing. No cause inferred. Repeated with the same fixture and another upstream.',comparisons=' '.join(r['job'] for r in oc['checks'])),missing:dict(type='transient deadline miss',finding='Two UDP responses verified by captures on both sides arrived after the two-second deadline. Counters and interval rules showed no drop or rewrite. Cause not isolated.',comparisons=' '.join(links))}
assert oc['alternate_setup']['before_enabling']
mapping[oc['alternate_setup']['job']]=dict(type='fixture baseline',finding='A TCP4 baseline failed before enabling the guard. The substitute upstream initially had static host records only, while the client used a randomized hostname. Repeated with the private test DNS service.',comparisons='ocrDns/000')
raw=next(m for r,e,m in campaign('socksAlt',False) if r['job']=='socksAlt/000')
keys=['server','transport','tester_sha256','workload','pace','combo','fw','mode','base','packet-tools_rc']
base=P(raw['base'])
assert base==w/'vm/v11/prepared/ow24-guard.qcow2' and sha(base)==read(base.with_suffix('.json'))['sha256']
extra=[]
for r,e,m in campaign('ipv6Repeat'):
 assert raw['packet-tools_rc']==m['packet-tools_rc']==0
 assert len([v for v in raw['command'] if 'addon-ow24.raw' in v and v in m['command']])==1
 assert all(raw[k]==m[k] for k in keys),[k for k in keys if raw[k]!=m[k]]
 assert m['server']=='sing-box' and m['workload']=='track' and m['pace']==1 and m['transport']=='socks'
 proof=next(q for q in csvs('wire-complete') if q['job']==r['job'])
 assert proof['errors']=='0' and proof['requests']==proof['both_sides']
 extra.append(r['job'])
assert len(extra)==3
mapping['socksAlt/000']=dict(type='transient deadline miss',finding='A fresh IPv6 UDP exchange exceeded the two-second deadline. Both endpoint captures contain request and reply, with no guard counter change. The next exchange succeeded.',comparisons=' '.join(extra))
row,d,m=next((r,d,m)for r,d,m in campaign('superviseTrace',False)if r['job']=='superviseTrace/000')
assert m['failure_phase']=='active' and m['fw']=='ow25'
assert "proxy_guard.main.enabled='0'" in (d/'scope.log').read_text()
src=read(d/'setup/complete.json')
assert not src['ok'] and "('apply', {'ok': False, 'error': 'setup_transaction_busy'})" in src['error']
old=read(d/'runtime/setup-result.json')
assert old['phase']=='confirmed' and old['reason']=='explicit_off' and old['ok']
assert not (d/'procd/complete.json').exists()
runs=[]
checks=[]
for n in ['procdRecheck','applyControl']:
 for r,dd,mm in campaign(n):
  assert read(dd/'setup/complete.json')['ok']
  file=dd/'procd/complete.json';probe=read(file)
  assert probe['ok'] and probe['original_configuration_restored'] and len(probe['cycles'])==8
  if n=='applyControl':
   assert mm['setup_control_sha256']==sha(w/'opt/proto/setupguard11.py')
   f=dd/'setup/collision.json';record=read(f)
   assert record['error']=='setup_transaction_busy' and all(record[k]is True for k in ['confirmed_unchanged','draft_unchanged','enabled_still_off','uncommitted','same_session_retry_confirmed'])
   checks.append(dict(job=r['job'],run=r['run'],firmware=r['firmware'],**record,cycles=8,setup_sha256=sha(f),recovery_sha256=sha(file),test_sha256=mm['setup_control_sha256']))
  else:
   assert mm['base']==m['base'] and mm['combo']==m['combo'] and mm['mode']==m['mode']
   runs.append(r['job'])
assert len(runs)==len(checks)==2 and {r['firmware'] for r in checks}=={'ow24','ow25'}
table('settings-contention',checks)
mapping['superviseTrace/000']=dict(type='setup contention',finding='A direct configuration commit immediately preceded a separate apply. The setup call reported a busy transaction before supervision testing. The previous configuration remained off. Two exact reruns and two forced contention controls verified recovery.',comparisons=' '.join(runs))
r,d,m=next((r,d,m)for r,d,m in campaign('trojanPinned',False) if r['job']=='trojanPinned/000')
assert m['failure_phase']=='client-start' and 'UnboundLocalError' in (d/'client-start.log').read_text() and 'ssl' in (d/'client-start.log').read_text()
pin=[]
for n in ('pinRecheck','trojanPinned'):
 for r,dd,mm in campaign(n,False):
  if r['job']=='trojanPinned/000':continue
  assert r['passed']=='True' and mm['transport']=='trojan'
  if n=='trojanPinned':assert mm['pinned_fixture']=='stock'
  f=dd/'pg-integration-result.json'
  assert read(f)['ok'] and 'INFO private Trojan certificate SHA256' in (dd/'client-start.log').read_text()
  assert 'PASS current fixture pins the certificate' in (dd/'prep-fixture.log').read_text()
  pin.append(dict(job=r['job'],run=r['run'],firmware=mm['fw'],mode=mm['mode'],checks=len(read(f)['checks']),fixture_pin_observed=True,outcome_sha256=sha(f),configuration_sha256=sha(dd/'client-start.log')))
assert len(pin)==4 and len({(r['mode'],r['firmware'])for r in pin})==4
table('pinned-fixture',pin)
mapping['trojanPinned/000']=dict(type='obsolete test harness',finding='The older harness inserted a duplicate certificate pin calculation and an extra local import into the current fixture. The test stopped before the client could start. Repeated using the single existing pin.',comparisons='pinRecheck/000')
initial=read(dest/'interrupted-steady.json')
assert list(initial['denied'].keys()) and initial['prior_successes']==1800 and len(initial['denied'])==4
again=csvs('steady-rechecks')
assert len(again)==2 and all(v['passed']=='1920' and v['failed']=='0' for v in again)
mapping[initial['job']]=dict(type='interruption during long observation',finding='The fast watcher withdrew the permit. A four-flow sample failed after 450 successful samples. The test stopped before the configured recheck time. The triggering observation was unavailable. Two further two-hour runs include an additional status observer.',comparisons=' '.join(v['job']for v in again))
import ast,subprocess as sp,shlex
cross={}
for r,e,m in campaign('delayControl',False):
 assert r['passed']=='False' and 'AssertionError: fresh service lease not established' in (e/'test.log').read_text()
 assert read(e/'steady/samples.json')==[]
 match=next(d for d in csvs('delay-injection') if d['firmware']==r['firmware'])
 mapping[r['job']]=dict(type='test precondition',finding='The first delay experiment expected remaining lease time in milliseconds. The nft output used seconds. No fault was injected until the units in the laboratory driver were corrected.',comparisons=match['job'])
old=next((r,e)for r,e,m in campaign('boundary',False) if r['job']=='boundary/006')
source=(old[1]/'test.log').read_text()
assert 'PASS real transaction confirmed' in source and 'native016_heartbeat.py' in source
v=ast.literal_eval(source.split('AssertionError: ')[-1])
assert v['enabled'] and v['mode']=='monitor' and v['enforcement']=='off' and v['phase']=='starting'
def extract(path):
 data=sp.check_output(['debugfs','-R','cat '+path,'opt/legacyInspect11/root-copy.img'],stderr=sp.DEVNULL,text=True)
 return {p[1]:p[2] for line in data.splitlines() if (p:=shlex.split(line,comments=True)) and p[0]=='option' and p[1] in ('mode','check_mode','enabled','startup_grace','setup_complete','interval')}
active=extract('/etc/config/proxy_guard')
before=extract('/opt/pgvm/boot019-before-fresh.conf')
assert active==extract('/etc/proxy-guard/setup/confirmed') and active['mode']=='monitor' and before['mode']=='guard' and before['startup_grace']=='0'
checked=[]
for r,e,m in campaign('legacyRecheck'):
 s=(e/'test.log').read_text()
 assert 'PASS real transaction confirmed' in s and 'PASS interface apply events cannot mask a stopped daemon heartbeat' in s and 'PASS legacy VM assertions native016_heartbeat 1' in s
 checked.append(r['job'])
assert len(checked)==3
mapping[old[0]['job']]=dict(type='legacy setup mismatch',finding='The initial run confirmed monitor mode with 150 seconds of startup grace before reaching the heartbeat fault. The input requested guard mode and no startup grace. Three unmodified repeats passed. The exact interleaving was not recorded.',comparisons=' '.join(checked))
save('legacy-mode-review',dict(job=old[0]['job'],prior=before,observed=active,successful_repeats=checked,source_log_sha256=sha(old[1]/'test.log')))
src,base,first=next((r,e,m)for r,e,m in campaign('wireProtocols',False) if r['job']=='wireProtocols/010')
events=[json.loads(x)for x in (base/'runtime/fast-events.jsonl').read_text().splitlines()]
ix=next(i for i,r in enumerate(events) if r['event']=='fast_permit_expired')
history=[json.loads(x)for x in (base/'pg-native-status-history.jsonl').read_text().splitlines()]
gaps=[(b['observed_monotonic']-a['observed_monotonic'],a,b)for a,b in zip(history,history[1:])]
gap,before,after=max(gaps,key=lambda x:x[0])
assert 32<gap<33 and before['status']['enforcement']=='allowing' and after['status']['enforcement']=='blocked'
assert history[-1]['status']['enforcement']=='allowing' and history[-1]['status']['fast_watch']['stable_elapsed']==49
assert events[ix+1]['event']=='fast_restored' and events[ix+1]['time']==events[ix]['time']+2
d=(base/'system.log').read_text()
n=int(re.search('clocksource: Long readout interval.*cs_nsec: ([0-9]+)',d)[1])
assert 32e9<n<33e9
assert 'AssertionError: native client restart completes stable observation' in (base/'test.log').read_text()
trials=[]
for r,e,m in campaign('wireRecheck'):
 assert all(first[k]==m[k]for k in ('base','transport','tester_sha256','mode','fw','combo'))
 assert first['tester_sha256']==sha(w/'src/tests/native_client_fixture.py')
 value=read(e/'pg-integration-result.json')
 assert value['ok'] and len(value['checks'])==33
 control=read(e/'trojan-control.json')
 assert control['one_nibble_changed'] and [a['through_proxy']for a in control['observed']]==[True,False,False,True]
 assert all(a['peer_verified']for a in control['observed'])
 assert 'PASS native client restart completes stable observation' in (e/'test.log').read_text()
 trials.append(dict(job=r['job'],run=r['run'],checks=len(value['checks']),stable=True,digest=sha(e/'pg-integration-result.json')))
assert len(trials)==2
save('clock-stall',dict(job=src['job'],guest_kernel_gap_ns=n,guest_status_gap_s=gap,blocked_seconds_logged=2,final_stable_s=49,required_stable_s=60,system_log_sha256=sha(base/'system.log'),repeats=trials))
mapping[src['job']]=dict(type='guest clock interval',finding='The guest kernel reported a 32.414 second clock read interval. Permit expiry caused a block. The service recovered in two seconds but the deadline left 49 of 60 seconds for stability. Both fresh repeats completed with the original timing.',comparisons=' '.join(v['job']for v in trials))
checks=[]
for row,d,m in campaign('exitRepeat'):
 r=read(d/'exit/complete.json')
 assert r['ok'] and len(r['checks'])==44 and r['cloudflare_not_contacted'] and r['original_configuration_restored'] and r['real_https_and_socks']
 assert m['tester_sha256']==sha(w/'src/tests/native_exit_fallback.py')
 checks.append(row['job'])
assert len(checks)==2
z,d,m=next((r,e,s)for r,e,s in campaign('optEdges',False)if r['job']=='optEdges/019')
assert "('apply', {'ok': False, 'error': 'setup_transaction_busy'})" in (d/'test.log').read_text()
assert m['tester_sha256']==sha(w/'src/tests/native_exit_fallback.py')
mapping[z['job']]=dict(type='setup contention',finding='The initial off request met an occupied setup lock before the exit test began. Both identical repeats with a two-second probe timeout verified all 44 assertions.',comparisons=' '.join(checks))
final,e,m=next(campaign('lifeReady'))
a=(e/'https_fixture.log').read_text()
b=(e/'test.log').read_text()
assert 'TLS fixture ready after 1 retries' in a and '127.0.0.1:443' in a and 'LISTEN' in a
assert b.count('PASS ')==17 and 'PASS rollback removes all native 2.0.0 files' in b
assert 'PASS rollback restores all flows with other configurations intact' in b
for name,key in [('life','life/022'),('lifeRepeat','lifeRepeat/000')]:
 row,e0,m0=next((r,e0,m0)for r,e0,m0 in campaign(name,False)if r['job']==key)
 assert m0['failure_phase']=='https_fixture' and 'Failed to connect to 127.0.0.1' in (e0/'https_fixture.log').read_text()
 assert not (e0/'test.log').exists() and row['firmware']==final['firmware']
 mapping[key]=dict(type='local test environment',finding='The local TLS test server was unavailable after its restart. Both attempts stopped before package replacement. With a positive listener readiness check, the installation, downgrade and traffic assertions passed.',comparisons=final['job'])
save('rerun-findings',mapping)
print('rechecks',links)
