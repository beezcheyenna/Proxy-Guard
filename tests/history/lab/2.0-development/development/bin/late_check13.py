if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v13'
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
for d in sorted(o.glob('late-test/*'))+sorted(o.glob('late-proof/*')):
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
 # The state machine uses the current observation, then the logger samples
 # boot time again. Check the observation clock and the log clock separately.
 stage_names=['fast_blocked','fast_sensitive','fast_restored','fast_normal']
 ev=[next(z for z in transitions if z['event']==name and obs['reset_at']<=z['recorded_uptime']<=normal['observed_monotonic']) for name in stage_names]
 episodes=[x['incident']for x in ev]
 assert len({q['id']for q in episodes})==1
 state_at=[z['started_uptime']+z['elapsed']for z in episodes]
 log_at=[z['recorded_uptime']for z in ev]
 lag=[a-b for a,b in zip(log_at,state_at)]
 assert all(0<=x<=1 for x in lag),(d.name,log_at,state_at)
 assert episodes[0]['wait_remaining']==15 and episodes[0]['holding'] and episodes[0]['phase']=='delay'
 assert episodes[1]['wait_remaining']==0 and episodes[1]['holding']
 assert episodes[2]['phase']=='sensitive' and not episodes[2]['holding']
 assert episodes[3]['stable_elapsed']>=60 and episodes[3]['stable_required']==60
 assert 15<=state_at[1]-state_at[0]<=17 and state_at[1]<=state_at[2] and state_at[3]-state_at[2]>=59
 assert allowed_at-blocked_at>=15 and sensitive_at<=allowed_at and normal_at-allowed_at>=59
 assert restored['observed_monotonic']>=state_at[0]+15
 assert all(row['status']['enforcement']=='blocked' for row in rec if held['observed_monotonic']<=row['observed_monotonic']<state_at[0]+15)
 assert 15<=ev[1]['time']-ev[0]['time']<=17
 assert 15<=sensitive_at-blocked_at+lag[0]-lag[1]<=17
 if sensitive_at-blocked_at<15:assert lag[0]==1 and lag[1]==0 and sensitive_at-blocked_at==14
 late.append(dict(batch=d.parent.name,log_wait_s=sensitive_at-blocked_at,state_wait_s=state_at[1]-state_at[0],wall_wait_s=ev[1]['time']-ev[0]['time'],state_start_uptime=state_at[0],state_release_uptime=state_at[2],state_qualification_s=state_at[3]-state_at[2],block_recording_lag_s=lag[0],release_recording_lag_s=lag[2],log_sha256=sha(e/'runtime/fast-events.jsonl'),blocked_at=blocked_at,monitor_transition_at=sensitive_at,reopened_at=allowed_at,normal_at=normal_at,initial_fast_phase=t[1]['phase'],initial_fast_holding=t[1]['holding'],evidence_of_delay=True,firmware=m['fw'],client=m['combo'],test='additional interruption at end of qualification',trigger_elapsed_s=t[0]['stable_elapsed'],first_http=204,second_http=0,second_curl=second['curl_code'],blocked_flows=4,recovered_flows=4,delay_until_reopened_s=round(restored['observed_monotonic']-held['observed_monotonic'],3),requalification_s=round(normal['observed_monotonic']-restored['observed_monotonic'],3),normal_stable_s=t[3]['stable_elapsed'],checks=len(r['checks']),run=m['id'],observation_sha256=sha(f),result_sha256=sha(e/'pg-integration-result.json'),driver_sha256=m['tester_sha256'],server_sha256=m['fixture_sha256']))
 print(late[-1]['firmware'],late[-1]['trigger_elapsed_s'],late[-1]['second_curl'],late[-1]['requalification_s'])
if not os.getenv('INTERIM'):
 assert len(late)==4 and {(r['batch'],r['firmware'])for r in late}=={(b,f)for b in ['late-test','late-proof']for f in ['ow24','ow25']}
 assert all(any(r['firmware']==fw and 15<=r['log_wait_s']<=17 for r in late)for fw in ('ow24','ow25'))
 assert len({v['run']for v in late})==4
 table('x86-late-recovery',late)
