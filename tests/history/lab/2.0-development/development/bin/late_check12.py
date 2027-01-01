if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v12'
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

late=[]
for d in sorted(o.glob('late-test/*')):
 m=read(d/'manifest.json')
 if not m.get('stopped'):continue
 assert m['command'][m['command'].index('-smp')+1]=='1' and m['command'][m['command'].index('-m')+1]=='256'
 assert m['kvm']['enabled'] and m['powered_off'] and m['status']==0 and m['ok']and not m.get('capture_error')and not m.get('export_error')
 assert m['tester_sha256']==sha(w/'opt/proto/late-observe11.py') and m['fixture_sha256']==sha(w/'opt/proto/late-target11.py')
 e=d/'evidence'
 r=read(e/'pg-integration-result.json')
 assert r['ok'] and len(r['checks'])>=36
 f=e/'late-observation.json';obs=read(f)
 states=[obs[z]for z in ['edge','hold','restored','normal']]
 assert [z['enforcement']for z in states]==['allowing','blocked','allowing','allowing']
 t=[v['fast_watch'] for v in states]
 assert t[0]['stable_elapsed']>=58 and t[0]['phase']=='sensitive'
 assert states[1]['enforcement']=='blocked'
 assert t[2]['phase']=='sensitive' and t[3]['phase']=='normal'and t[3]['stable_elapsed']>=60
 assert not states[1]['last_probe_ok'] and states[2]['last_probe_ok'] and states[3]['last_probe_ok']
 primary,second=states[1]['probes']
 assert primary['http_code']==204 and primary['ok']and second['http_code']==0 and not second['ok']
 for key,expected in [('the late secondary target loss closes all four paths',False),('the paths reopen after the second recovery delay',True)]:
  check=next(c for c in r['checks'] if c.startswith(key))
  proof=json.loads(check[len(key):])
  assert proof==dict.fromkeys(['tcp4','udp4','tcp6','udp6'],expected)
 timeline=[json.loads(l) for l in (e/'pg-native-status-history.jsonl').read_text().splitlines()]
 rec=[item for item in timeline if item['observed_monotonic']>=obs['reset_at']]
 held=next(z for z in rec if z['status']['enforcement']=='blocked')
 restored=next(z for z in rec if z['status']['enforcement']=='allowing' and z['observed_monotonic']>held['observed_monotonic'])
 normal=next(z for z in rec if z['observed_monotonic']>restored['observed_monotonic'] and z['status']['fast_watch']['phase']=='normal')
 during=[z['status']for z in rec if held['observed_monotonic']<=z['observed_monotonic']<restored['observed_monotonic']]
 assert len(during)>=6 and all(z['enforcement']=='blocked' for z in during)
 assert any(z['fast_watch']['phase']=='delay' and z['fast_watch']['holding'] and z['fast_watch']['stable_elapsed']==0 for z in during)
 transitions=[json.loads(l) for l in (e/'runtime/fast-events.jsonl').read_text().splitlines()]
 periods=[(v['event'],v['recorded_uptime'])for v in transitions if obs['reset_at']<=v['recorded_uptime']<=normal['observed_monotonic']]
 blocked_at=next(time for name,time in periods if name=='fast_blocked')
 sensitive_at=next(time for name,time in periods if name=='fast_sensitive')
 allowed_at=next(time for name,time in periods if name=='fast_restored')
 normal_at=next(time for name,time in periods if name=='fast_normal')
 assert 15<=sensitive_at-blocked_at<=17 and sensitive_at<=allowed_at and normal_at-allowed_at>=59
 late.append(dict(blocked_at=blocked_at,monitor_transition_at=sensitive_at,reopened_at=allowed_at,normal_at=normal_at,initial_fast_phase=t[1]['phase'],initial_fast_holding=t[1]['holding'],evidence_of_delay=True,firmware=m['fw'],client=m['combo'],test='additional interruption at end of qualification',trigger_elapsed_s=t[0]['stable_elapsed'],first_http=204,second_http=0,second_curl=second['curl_code'],blocked_flows=4,recovered_flows=4,delay_until_reopened_s=round(restored['observed_monotonic']-held['observed_monotonic'],3),requalification_s=round(normal['observed_monotonic']-restored['observed_monotonic'],3),normal_stable_s=t[3]['stable_elapsed'],checks=len(r['checks']),run=m['id'],observation_sha256=sha(f),result_sha256=sha(e/'pg-integration-result.json'),driver_sha256=m['tester_sha256'],server_sha256=m['fixture_sha256']))
 print(late[-1]['firmware'],late[-1]['trigger_elapsed_s'],late[-1]['second_curl'],late[-1]['requalification_s'])
if not os.getenv('INTERIM'):
 assert len(late)==2 and set(r['firmware']for r in late)=={'ow24','ow25'}
 table('x86-late-recovery',late)
