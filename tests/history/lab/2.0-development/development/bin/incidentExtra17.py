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

dev=os.environ.get('INTERIM')=='1'
if not dev:
 entries={r['job']:r for r in csvs('cases')}
def artifacts(key,expect):
 series,index=key.split('/')
 if dev:
  src=o/'campaigns'/series/'progress.json'
  rows=read(src)
  if key in ('compat/000','compat/014') and not (o/'admission-batch/merged').exists():rows=read(o/'admission-batch/queue.json')
  st=next(r for r in rows if r['index']==int(index)and r.get('series',series)==series)
  assert st['state']==('passed' if expect else 'review')
  root=o/'runs'/st['ref']
 else:
  rec=entries[key]
  root=o/'runs'/rec['run']
  assert (rec['passed']=='True')==expect and sha(root/'manifest.json')==rec['manifest_sha256']
 m=read(root/'manifest.json')
 assert m['ok']==expect and m['stopped'] and m['powered_off'] and m['kvm']['enabled']
 assert m['test_rc']==(0 if expect else 1)
 return m,root/'evidence'

import datetime
def lastphase(log):
 z=[json.loads(x)for x in log.read_text().splitlines()]
 assert len(z)>10 and all(r['observed_monotonic']>=p['observed_monotonic'] for p,r in zip(z,z[1:]))
 last=z[-1]['status']
 assert last['phase']=='healthy' and last['enforcement']=='allowing' and last['fast_watch']['phase']=='sensitive'
 return last['fast_watch']['stable_elapsed']
def linked(key):
 m,e=artifacts(key,False)
 assert m['mode']=='web'and m['combo']=='ocr'and m['fw']=='ow24' and m['test']=='final_matrix'
 if key.startswith('matrixAgain/'):
  assert m['transport']=='socks' and not m.get('addon')
  s=(e/'test.log').read_text()
  assert 'previous=sys.argv[1]' in s and s.strip().endswith('IndexError: list index out of range') and 'PASS actual upstream init invoked'not in s
  return dict(job=key,client='OpenClash',category='harness missing previous-client argument',checks=0,terminal_observation_s='',firmware=m['fw'],log_sha256=sha(e/'test.log'))
 d=e/'pg-acceptance/candidate8-matrix'
 a=read(d/'complete.json')
 bad=next(x for x in a['cases']if not x['ok'])
 assert not a['ok']and len(a['cases'])==2 and sum(x['ok'] for x in a['cases'])==1
 assert m['addon']=='late10'and bad['checks']==35 and 'AssertionError: native client restart completes stable observation:'in bad['error']
 duration=lastphase(d/bad['case']/'pg-native-status-history.jsonl')
 log=(e/'system.log').read_text(errors='replace')
 if key.startswith('finalMatrix'):
  assert bad['case']=='ocr' and '健康许可已过期' in log
  why='renewal interrupted during recovery window'
 elif key.startswith('matrixReplay/'):
  assert bad['case']=='ocr' and 'UDP: timeout, udp_reply, 2001ms' in log
  timeouts=[json.loads(v)['status'] for v in (d/'ocr/pg-native-status-history.jsonl').read_text().splitlines()]
  assert any(t.get('block_reasons')==['udp'] and t.get('udp_probe',{}).get('milliseconds')==2001 and t.get('last_connectivity_ok') and t.get('exit_check',{}).get('ok') for t in timeouts)
  why='web and exit checks passed, UDP response timeout during recovery window'
 else:
  assert bad['case']=='oct' and '无法校验出口 IPv4' in log
  why='exit check unavailable during recovery window'
 return dict(job=key,client=bad['case'],category=why,checks=35,terminal_observation_s=duration,firmware=m['fw'],log_sha256=sha(d/'complete.json'))
result=[linked(k)for k in ['finalMatrix/000','matrixStatus/000','matrixAgain/000','matrixAgain/001','matrixReplay/000']]
m,e=artifacts('compat/014',False)
t=e/'client-pair'
assert m['fw']=='is24'and m['combo']=='hpt'and m['test']=='client_pair'
assert read(e/'native-client-pair-result.json')['reset']['status']=='verified'
public=read(t/'public/integration.json')
web=read(t/'web/integration.json')
assert public['ok']and len(public['checks'])==33
assert not web['ok']and len(web['checks'])==32 and 'AssertionError: native client restart completes stable observation:' in web['error']
assert 'native client restart restores TCP/UDP IPv4/IPv6 forwarding'in web['checks'][-1]
assert 'curl=56, HTTP=0, 4539ms'in(e/'system.log').read_text(errors='replace')
result.append(dict(job='compat/014',client='hpt',category='HTTPS transport error during web recovery window',checks=65,terminal_observation_s=lastphase(t/'web/pg-native-status-history.jsonl'),firmware='is24',log_sha256=sha(t/'web/integration.json')))
schedule=[]
for i,k in enumerate(['clientSchedule/000','schedAgain/000','schedAgain/001']):
 m,e=artifacts(k,bool(i))
 assert (m['fw'],m['test'],m['combo'],m['mode'])==('ow24','schedule_client','pwx','public')
 a=[json.loads(x)for x in (e/'schedule-states.jsonl').read_text().splitlines()]
 gaps=[(j,round(v['wall']-a[j-1]['wall'],2))for j,v in enumerate(a)if j>0]
 unusual=[(j,g) for j,g in gaps if g>=6]
 trace=(e/'test.log').read_text()
 if i:
  assert 'PASS actual scheduled start independently closes protected traffic' in trace
  assert 'PASS fresh scheduled evidence releases directly into sensitive observation' in trace
  assert 'PASS fresh IPv4/IPv6 TCP/UDP actual forwarding expected False: [False, False, False, False]' in trace
  assert trace.strip().endswith('PASS fresh IPv4/IPv6 TCP/UDP actual forwarding expected True: [True, True, True, True]')
 else:
  assert 'AssertionError: condition timeout' in trace
  assert [x[1]for x in unusual]==[6.63,6.38]
  for j,g in unusual:
   assert a[j]['status']['enforcement']=='blocked' and a[j]['status']['block_reasons']==['permit']
   assert any(x['status']['enforcement']=='allowing'for x in a[j+1:j+6])
  assert (e/'system.log').read_text(errors='replace').count('健康许可已过期')==2
 schedule.append(dict(job=k,passed=bool(i),polls=len(a),longest_gap_s=max(g for _,g in gaps),over_six_s=len(unusual),log_sha256=sha(e/'schedule-states.jsonl'),test_sha256=sha(e/'test.log')))
print('clock',[(r['job'],r['longest_gap_s']) for r in schedule])
print('switching',[(x['job'],x['terminal_observation_s'])for x in result])
if dev:quit()

verify=[]
for group in ['matrixControl','switchReplay','clientRetryIsHpt']:
 for j in [0,1]:
  key=group+'/%03d'%j
  m,e=artifacts(key,True)
  if group=='clientRetryIsHpt':
   t=read(e/'native-client-pair-result.json')
   assert m['fw']=='is24' and m['combo']=='hpt'and t['ok']and t['reset']['status']=='verified'
   assert set(t['modes'])=={'web','public'}
   n=0
   for mode in ['web','public']:
    z=read(e/'client-pair'/mode/'integration.json')
    assert z['ok'] and len(z['checks'])==33 and z['checks'][-1]=='native client restart completes stable observation'
    n+=33
   proof=e/'native-client-pair-result.json'
  else:
   assert m['fw']=='ow24'and m['combo']=='ocr' and m['addon']=='late10' and m['mode']=='web'
   if group=='switchReplay':assert m['tester_sha256']==sha(w/'opt/proto/matrixfix1.py')
   f=e/'pg-acceptance/candidate8-matrix'
   proof=f/'complete.json';z=read(proof)
   assert z['ok']and [u['case'] for u in z['cases']]==['ocr','oct'] and all(u['ok']and u['checks']>=38 and not u['error']for u in z['cases'])
   assert all(read(f/k/'complete.json')['process_rc']==0 for k in ['ocr','oct'])
   n=sum(u['checks'] for u in z['cases'])
  verify.append(dict(job=key,fw=m['fw'],run=m['id'],checks=n,proof_sha256=sha(proof)))
flags=read(dest/'rerun-findings.json')
for r in result:
 mask='clientRetryIsHpt' if r['client']=='hpt' else 'switchReplay' if r['job'].startswith('matrixStatus')else 'matrixControl'
 assert set(flags[r['job']]['comparisons'].split())=={v['job']for v in verify if v['job'].startswith(mask+'/')}
table('steady-window-observations',result)
table('steady-window-retests',verify)
table('schedule-observation-retests',schedule)
