if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')

import time
partial=bool(os.environ.get('INTERIM'))
runs=[];obs=[];missed=[];passed=collections.defaultdict(list)
want=['ow24','ow25','im24','im25','is24','is25']
pattern=r'^PASS (heartbeat_watch|fast_watch|daemon) stop=(True|False) both kernel permits withdrawn in ([0-9.]+)s and all four paths blocked$'
for mf in sorted((o/'runs').glob('*-engine_fault-pwx-*/manifest.json')):
 m=read(mf)
 if not m.get('stopped'):
  if partial:continue
  raise RuntimeError(mf.parent.name+' still active')
 d=mf.parent;e=d/'evidence';key=m['id']
 assert m['test']=='engine_fault'and m['combo']=='pwx'and m['fw']in want and m['id']==d.name and m['kvm']['enabled']
 assert m['command'][m['command'].index('-nic')+1]=='none'
 flags=bool(m.get('clock_test'))
 if flags:
  assert m['clock_test']==sha(w/'src/tests/native_engine_fault.py') and m['clock_script']==sha(w/'bin/engineClock26.py')
 data=log(e,'test')if(e/'test.log').is_file()else ''
 seen=re.findall(pattern,data,re.M)
 expected=[(v,str(b)) for b in [True,False] for v in ('heartbeat_watch','daemon','fast_watch')]
 assert [t[:2]for t in seen]==expected[:len(seen)]
 good=m['ok']and m['status']==0 and m['powered_off'] and not any(m.get(k)for k in ['error','capture_error','export_error','end_error','test_rc','integrity_rc'])
 if good:
  assert len(seen)==6 and data.count('PASS the replacement cannot reuse pre-interruption proof')==6 and data.count('PASS fresh proof restores every path')==6
  assert 'Traceback'not in data and 'service stop retains the blocking policy'in data
  assert 'PASS missing observer alone cannot create a permission'in data and 'PASS repaired packages pass startup validation'in data
  absent=read(e/'missing-observer.json')
  assert absent['revoked']and not any(absent['echoes'])
  passed[(m['fw'],flags)].append((m['start'],key))
 else:missed.append(((m['fw'],flags),m['end'],key))
 ts=e/'engine-poll26.json'
 rows=read(ts) if ts.exists()else []
 if flags and good:assert len(rows)==len(seen)
 if rows:assert flags
 for i,r in enumerate(rows):
  role=r['role'];limit=6 if role=='fast_watch'else 4
  assert r['limit']==limit and (role,str(r['pause']))==expected[i]
  a=r['samples']
  assert all(x[0]<=x[1] for x in a)
  assert all(prev[1]<=curr[0]for prev,curr in zip(a,a[1:]))
  elapsed=(r.get('returned')or r['interrupted'])-r['started']
  ok='returned'in r and elapsed<limit and bool(a and a[-1][-1])
  if good:assert ok and abs(float(seen[i][2])-elapsed)<.08
  obs.append(dict(firmware=m['fw'],run=key,role=role,action='pause'if r['pause']else 'terminate',checks=len(a),timely=ok,observed_seconds=round(elapsed,5),time_limit_s=limit,late_read_closed=r.get('first_read_after_timeout',''),largest_interval_s=round(max([v[0]-u[0]for u,v in zip(a,a[1:])]or[0]),4),slowest_kernel_query_s=round(max([x[1]-x[0]for x in a]or[0]),4),evidence_sha256=sha(ts)))
 mr=re.findall(r'^([^ ]+(?:Error|Exception)):(.*)$',data,re.M)
 runs.append(dict(run=key,firmware=m['fw'],timing_enabled=flags,success=good,verified_interruptions=len(seen),peak_s=max([float(x[2])for x in seen]or[0]),failure=(mr[-1][0]+mr[-1][1][:125])if mr else m.get('error',''),manifest_sha256=sha(mf),testlog_sha256=sha(e/'test.log')if(e/'test.log').is_file()else ''))
unresolved=[key for k,t,key in missed if not any(start>t for start,j in passed[k])]
outstanding=[fw for fw in want if not passed[(fw,True)]]
print(len(runs),'attempts',len(obs),'timings',len(missed),'missed',unresolved,'outstanding',outstanding)
if obs:table('engine-withdrawal-times',obs)
if runs:table('engine-revocation-tests',runs)
if not partial:
 assert not unresolved and not outstanding and all(passed[(n,False)]for n in ['ow24','ow25'])
 reached=[r for r in obs if any(v['run']==r['run'] and v['success']for v in runs)]
 assert len(reached)>=36 and all(v['timely']for v in reached)
 save('engine-withdrawal-summary',dict(timed_firmwares=6,attempts=len(runs),initial_or_repeat_incomplete=len(missed),unresolved=unresolved,validated_timed_observations=len(reached),max_s={k:max(v['observed_seconds']for v in reached if v['role']==k)for k in ['heartbeat_watch','daemon','fast_watch']},test_sha256=sha(w/'src/tests/native_engine_fault.py'),scope='Each passing attempt requires both timed kernel permits to be absent, blocked IPv4 and IPv6 TCP and UDP probes, and recovery with new proof. Timed controls record the original polling calls. The first incomplete observation remains in the ledger.'))
