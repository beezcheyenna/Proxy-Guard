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


import ast
ob=o
data=(w/'bin/checkedDelivery20.py').read_text()
seg=data[data.index("p=ob/'campaigns/pendingCheck/progress.json'"):data.index("for n in ('precision','precisionSame19')")]
exec(compile(seg,'bin/checkedDelivery20.py','exec'))
if (o/'campaigns/precisionTest20/progress.json').exists():measured(ob,'precisionTest20',False)
lifecycle=[]
for r in read(o/'campaigns/lifecycleConfirm20/progress.json'):
 assert r['state']=='passed'and not r['rc']
 root=o/'runs'/r['ref'];d=root/'evidence';m=read(root/'manifest.json')
 assert m['ok']and m['test_rc']==0 and m['stopped']and m['powered_off']and m['status']==0 and m['kvm']['enabled']
 assert not any(m.get(k)for k in ('capture_error','export_error','error','end_error'))
 assert m['id']==r['ref']and m['fw']==r['args'][0]
 assert 'PASS boot-guard lifecycle assertions with current single package and live session' in P(r['log']).read_text()
 f=d/'lifecycle-output.json';v=read(f)
 assert v['resolved'] and v['retained'] and v['same'] and not v['pending']and v['rc']==0
 assert v['confirmed']==v['after']==v['before']and re.fullmatch('[0-9a-f]{64}',v['after'])
 lifecycle.append(dict(job='lifecycleConfirm20/'+str(r['index']).zfill(3),firmware=m['fw'],run=r['ref'],pending_after=False,retained=True,manifest_sha256=sha(root/'manifest.json'),result_sha256=sha(f)))
assert collections.Counter(row['firmware']for row in lifecycle)=={'ow24':2,'ow25':2}
table('confirmed-lifecycle',lifecycle)
if records:table('release-interface-recovery',records)
if results:table('release-precision',results)
print('lifecycle',len(lifecycle),'interface cycles',len(records),'precision',len(results),'review',fail)
if os.getenv('INTERIM'):sys.exit()
assert len(records)==2*len(attempts)==20 and not fail
assert collections.Counter((q['firmware'],q['detector'])for q in records)==collections.Counter({(fw,mode):5 for fw in ('ow24','ow25')for mode in ('active','paused')})
assert len({r['run']for r in records})==10
assert len(results)==6 and collections.Counter(z['firmware']for z in results if z['test']=='sequence-aware')==collections.Counter(ow24=3,ow25=3)
assert sum(q['worker_mismatches']for q in results)==0 and all(q['passed']for q in results)
save('additional-release-tests',dict(release_manifest_sha256=sha(release/'SHA256SUMS'),confirmed_lifecycle_guests=4,interface_guests=10,interface_cycles=20,paused_worker_cycles=10,wire_probes=8*len(attempts),set_guests=6,observations=sum(q['queries']for q in results),precision_total_worker_mismatches=0))
