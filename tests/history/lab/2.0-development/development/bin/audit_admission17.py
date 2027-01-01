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

rows=[]
for tag,expected in [('v12',98),('v13',20)]:
 root=w/'artifacts'/tag;old=root/'admission-batch'
 before=read(old/'before.json');after=read(old/'queue.json')
 assert len(before)==len(after)==expected
 for r,t in zip(before,after):
  n=t['series'];i=t['index'];a=r['original']
  assert r['job']==n+'/'+str(i).zfill(3) and a['args']==t['args']and a['index']==i
  assert a['rc']==1 and a['state']=='review' and a['ref']==None
  assert sha(P(a['log']))==r['sha'] and P(a['log']).read_text().strip().endswith('RuntimeError: all VM slots busy')
  if t['state']in ('queued','running')and os.environ.get('INTERIM'):continue
  assert t['state']in ('passed','review') and t['ref'] and t['start']>a['end']
  assert t['driver']==a.get('driver','case')and t['env']==a.get('env',{})
  path=root/('stability' if t['driver']=='guard' else 'runs')/t['ref']/'manifest.json';m=read(path)
  assert m['id']==t['ref'] and m['stopped']
  if not os.environ.get('INTERIM'):
   assert read(old/(n+'-before.json'))[i]==a
   assert read(root/'campaigns'/n/'progress.json')[i]==dict(**t,admission_log_sha256=r['sha'])
  rows.append(dict(batch=tag,job=r['job'],test=t['args'][1],launcher_previous='all VM slots busy',vm_previously_started=False,initial_log_sha256=r['sha'],same_arguments=True,vm_run=t['ref'],manifest_sha256=sha(path),raw_result=t['state']))
print('checked',len(rows),'requeued VM starts')
if not os.environ.get('INTERIM'):
 assert len(rows)==len({r['vm_run'] for r in rows})==118
 assert len(set((r['batch'],r['job'])for r in rows))==118
 assert not any(v['vm_previously_started']for v in rows)
 table('launcher-recovery',rows)
