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

from collections import Counter
roles={'instance1','fast_watch','heartbeat','supervisor'}
def final_kill(j):
 a=j['after_kill']; assert a['new'] and a['new']!=a['old']
 t=a['transitions'][-1]
 assert t['seconds']<=25 and set(t['supervised'])==set(t['running'])==roles
 assert int(a['new'].split(':')[0])==t['running']['instance1']
 assert all(a['procd']['proxy-guard']['instances'][name]['respawn']['retry']>0 and a['procd']['proxy-guard']['instances'][name]['pid']==t['running'][name] for name in roles)
 return round(t['seconds'],4)
regression=[]
for row,e,m in campaign('regression',False):
 if row['test']!='procd_budget':continue
 assert row['passed']=='True'
 j=read(e/'procd/complete.json')
 assert j['ok'] and len(j['cycles'])==6 and m['tester_sha256']==sha(w/'src/tests/native_procd_budget.py')
 regression.append(dict(after_kill_s=final_kill(j),job=row['job'],cycles=len(j['cycles']),sha256=sha(e/'procd/complete.json')))
assert len(regression)==2
output=[]
for n,num,cycles,suffix in [('supervise',4,6,2),('superviseStress',2,24,3),('superviseTrace',2,8,4),('procdRecheck',2,8,4),('applyControl',2,8,4)]:
 count=Counter()
 for r,d,m in campaign(n,False):
  assert r['passed']=='True',r['job']
  count[r['firmware']]+=1
  payload=w/'opt/pg13'/f'procd{suffix}.py'
  assert m['tester_sha256']==sha(payload)
  if n=='supervise':assert (w/'src/tests/native_procd_budget.py').read_bytes()==payload.read_bytes() or os.getenv('INTERIM')=='1'
  f=d/'procd/complete.json'
  obj=read(f)
  assert obj['ok'] and obj['original_configuration_restored'] and not obj['expected_old_failure']
  assert len(obj['cycles'])==cycles
  assert any('genuine process failure' in s for s in obj['checks'])
  entry=dict(after_kill_s=final_kill(obj),job=r['job'],firmware=r['firmware'],tester_sha256=m['tester_sha256'],final_test=n=='supervise',cycles=cycles,restored=True,sigkill_respawn=True,observations=[],sha256=sha(f))
  for a in obj['cycles']:
   inst=a['procd']['proxy-guard']['instances']
   assert set(inst)==roles and all(v['running'] and v['respawn']['retry']>0 for v in inst.values())
   assert a['new']!=a['old'] and int(a['new'].split(':')[0])==inst['instance1']['pid']
   t=a['transitions'][-1]
   assert t['seconds']<=18 and set(t['supervised'])==set(t['running'])==roles
   window=dict(ordinal=a['cycle'],from_apply=round(a['seconds'],4),wait_for_all=round(t['seconds'],4),candidate_samples=len(a['transitions']))
   if suffix==4:
    hist=a['history']
    assert hist and all('error'not in s for s in hist)
    def enabled(s):return sorted(k for k,v in s['pids'].items() if v[0] and v[1]>0)
    window['events']=[dict(elapsed=round(s['done']-a['start'],4),supervised=enabled(s),published=sorted(s['pids']),which='old' if s['pids'].get('instance1',[None])[0]==a['old'] else 'new' if s['pids'].get('instance1',[None])[0]==a['new'] else 'other' if 'instance1' in s['pids'] else 'none') for s in hist]
    assert set(enabled(hist[-1]))==roles and window['events'][-1]['which']=='new',window
   entry['observations'].append(window)
  output.append(entry)
 assert count==({'ow25':2} if n=='procdRecheck' else {'ow24':num//2,'ow25':num//2}),count
allcycles=[i for a in output for i in a['observations']]
assert len(allcycles)==120
print('cycles',len(allcycles),'max time from apply',max(v['from_apply']for v in allcycles),'partial',sum(v['candidate_samples']>1 for v in allcycles))
print(Counter((e['which'],len(e['published']),len(e['supervised']))for i in allcycles for e in i.get('events',[])))
save('busy-restarts',dict(initial=regression,replays=output))
