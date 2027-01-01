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


def verified_steady_attempts():
 mapping={"extended":["ow24","ow25","im24","im25","is24","is25"]}
 for fi in sorted((o/'campaigns').glob('extendedRepeat24*/progress.json')):
  rep=read(fi)
  assert rep and all(r['args'][0]in mapping['extended']for r in rep)
  assert len({r['args'][0]for r in rep})==len(rep)
  mapping[fi.parent.name]=[r['args'][0]for r in rep]
 selected={};initial={};seen=set()
 for name,expected in mapping.items():
  entries=read(o/'campaigns'/name/'progress.json')
  assert [r['args'][0] for r in entries]==expected
  for r in entries:
   fw=r['args'][0];job=name+'/'+str(r['index']).zfill(3)
   assert r['args']==[fw,'steady_state','pwx'] and r['state']in ('review','passed')
   base=o/'runs'/r['ref'];m=read(base/'manifest.json')
   assert m['id']==r['ref'] and m['id']not in seen and m['fw']==fw and m['kvm']['enabled'] and m['stopped'] and m['status']==0
   assert m['tester_sha256']==sha(w/'opt/proto/extendedState14.py') and m['duration_seconds']==21600
   assert (r['state']=='passed')==m['ok'] and m['ok']==(r['rc']==0)
   if name!='extended':
    assert fw in initial and m['start']>initial[fw] and fw not in selected
   seen.add(m['id'])
   if m['ok']:
    assert fw not in selected and m['powered_off']
    selected[fw]=dict(**r,job=job)
   else:
    assert fw not in selected
    initial[fw]=m['end']
 assert set(selected)==set(mapping['extended'])
 for fw,t in initial.items():assert read(o/'runs'/selected[fw]['ref']/'manifest.json')['start']>t
 return list(selected.values())
completed=[]
rem=[]
for r in verified_steady_attempts():
 d=o/'runs'/r['ref'];m=read(d/'manifest.json')
 result=d/'evidence/steady/complete.json'
 c=read(result)
 assert c['ok']and c['original_configuration_restored']and not c.get('capture_error')
 assert c['duration_seconds']==m['duration_seconds']and c['passive']['completed']
 assert c['checks'][0].startswith('all installed final package payload hashes match')
 assert 'four protected flows pass before' in c['checks'][1] and any('four protected flows pass after' in t for t in c['checks'])
 assert m['status']==m['test_rc']==0 and m['command'][m['command'].index('-nic')+1]=='none'
 assert not any(m.get(k) for k in ('capture_error','error','export_error','end_error'))
 assert m['duration_seconds']%15==0 and m['end']>m['start']+m['duration_seconds']
 completed.append(dict(job=r['job'],id=m['id'],firmware=m['fw'],duration_s=m['duration_seconds'],start=m['start'],finish=m['end'],result_sha256=sha(result),manifest_sha256=sha(d/'manifest.json')))
assert len(completed)==6
save('verified-extended',completed)
print('passed',sum(v['duration_s'] for v in completed),'s')
