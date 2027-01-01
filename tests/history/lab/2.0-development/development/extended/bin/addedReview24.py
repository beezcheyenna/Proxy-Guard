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



body=P('bin/addedTests23.py').read_text()
assert body.count('exec(compile(seg,')==1
pending=read(o/'campaigns/pendingCheck/progress.json')
assert len(pending)==10 and [z['index']for z in pending]==list(range(10))
assert [z['state']for z in pending]==['passed']*7+['review','passed','passed']
initial=pending[7]
assert initial['detail']=="'powered_off'" and initial['args']==['ow25','native016_pending','pws']
rows=[];index='pendingCheck/007';followups=[]
for path in sorted(o.glob('campaigns/pendingFresh24*/progress.json')):
 a,=read(path)
 followups.append((path.parent.name+'/000',a))
if not followups:raise AssertionError('missing follow-up run')
late=None
for label,v in [(index,initial),*followups]:
 assert v['args']==initial['args']and v['state'] in ('review','passed') and v['rc']==0
 root=o/'runs'/v['ref'];d=root/'evidence';m=read(root/'manifest.json')
 assert m['id']==v['ref']and m['fw']==v['args'][0]and m['kvm']['enabled'] and m['ok']and m['test_rc']==0 and m['status']==0 and m['stopped']
 assert not any(m.get(k)for k in ('capture_error','export_error','error','end_error'))
 assert m['command'][m['command'].index('-nic')+1]=='none'and m['addon']=='late10'and m['integrity_rc']==0
 assert 'ALL PENDING POLICY AND REAL NETIFD CASES PASSED'in log(d,'test')and'PASS legacy VM assertions native016_pending 7'in log(d,'test')
 if label!=index:
  assert v['start']>rows[-1]['finished']and sha(d/'legacy/executed.py')==rows[0]['script_sha256'] and late is None
 if v['state']=='passed':
  assert m['powered_off']and label!=index
  late=dict(v);late['extra_job']=label
 else:
  assert v.get('detail')=="'powered_off'"and m.get('powered_off')is None
 rows.append(dict(initial_job=index,job=label,run=m['id'],firmware=m['fw'],guest_checks=True,stopped=m['stopped'],clean_poweroff_recorded=bool(m.get('powered_off')),accepted=v['state']=='passed',finished=v['end'],script_sha256=sha(d/'legacy/executed.py'),manifest_sha256=sha(root/'manifest.json'),evidence_sha256=sha(d/'test.log')))
assert late is not None and sum(x['accepted']for x in rows)==1
table('interface-repetitions',rows)
selected=[late if r is initial else r for r in pending]
assert len(selected)==10 and len({x['ref']for x in selected})==10
end="exec(compile(seg,'bin/checkedDelivery20.py','exec'))"
assert body.count(end)==1
change="""assert seg.count('attempts=read(p);')==1
seg=seg.replace('attempts=read(p);','attempts=selected;')
old_job="job='pendingCheck/'+str(r['index']).zfill(3)"
assert seg.count(old_job)==1
seg=seg.replace(old_job,"job=r.get('extra_job', 'pendingCheck/'+str(r['index']).zfill(3))")
"""+end
exec(compile(body.replace(end,change),'bin/addedTests23.py','exec'))
assert any(q['run']==late['ref']and q['job']==late['extra_job'] for q in records) and not any(q['run']==initial['ref']for q in records)
print('checked interface, precision and lifecycle',len(records),len(results),len(lifecycle))
