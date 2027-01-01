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
early=os.getenv('INTERIM')=='1'
def mkkey(t,i):return t+'/'+str(i).zfill(3)
docs={p.parent.name:read(p)for p in (o/'campaigns').glob('*/progress.json')}
main={p.parent.name for p in (w/'artifacts/v10/campaigns').glob('*/progress.json')}-{'compat','endurance','longPair'}
assert len(main)==87 and main<=set(docs)
allcases={mkkey(k,r['index']):r for k,rows in docs.items()for r in rows}
considered={k for k in allcases if k.split('/')[0]in main|{'compat'}}
assert len(considered)==488+84
for key,rows in docs.items():
 assert [r['index'] for r in rows]==list(range(len(rows)))
payload={}
for v in ['24','25']:
 f=read(w/'pkg'/(v+'-x86_64')/'files.json')['luci-app-proxy-guard']['files']
 assert 'etc/config/proxy_guard' in f and len(f)==103
 payload[v]={'/'+k:it for k,it in f.items()if k!='etc/config/proxy_guard'}
 assert payload[v]['/usr/lib/proxy-guard/extensions.lua']=='1cbffa09147432742d8447c31e0b3b8c49a1ce5917e74cfb54241d0807323989'
assert sha(release/'SHA256SUMS')=='e5b62fd1cce48e13e0a2ad3fbd0b4c9e5219c68fc4542e81b1532b18c63c5077'
check=collections.Counter();seen=set();failed=[];results={};records=[];a={};supp=collections.Counter()
for name,r in sorted(allcases.items()):
 status=r['state'];args=r['args'];series=name.split('/')[0]
 category='primary'if series in main else 'clients'if series=='compat'else 'repeat'if 'source_job'in r else 'additional'
 if status in ('running','queued'):
  check[category+'_'+status]+=1
  continue
 assert status in ('passed','review')
 ref=r.get('ref');ok=status=='passed'
 item=dict(job=name,category=category,firmware=args[0],test=args[1],options=' '.join(args[2:]),retry_for=r.get('source_job',''),run=ref or '',start_utc=r['start'],end_utc=r['end'],exit_code=r['rc'],controller_state=status,powered_off=False,success=False,kvm=False,payload_index=False,integrity_test=False,empty_success=False,traceback=False,manifest_sha256='',runtime_index_sha256='',output_sha256='')
 if ref:
  root=o/('stability'if args[1].startswith('safe-')else 'runs')/ref
  mf=root/'manifest.json';log=root/'evidence/test.log';md=root/'evidence/pg-final-runtime-manifest.json'
  meta=read(mf)
  assert ref==meta['id'] and meta['fw']==args[0]and ref not in seen,(name,ref)
  seen.add(ref);item.update(powered_off=bool(meta.get('stopped')and meta.get('powered_off')and meta.get('status')==0),kvm=bool(meta.get('kvm',{}).get('enabled')),manifest_sha256=sha(mf))
  if md.is_file():
   assert read(md)==dict(files=payload[args[0][-2:]]),name
   item.update(payload_index=True,runtime_index_sha256=sha(md))
  if log.is_file():
   t=log.read_text(errors='replace')
   item.update(output_sha256=sha(log),traceback='Traceback (most recent call last):'in t,empty_success=ok and not t.strip())
  item['integrity_test']=meta.get('integrity_rc')==0
  if ok:
   assert not r['rc'] and meta['ok'] and item['powered_off'] and item['kvm'] and not any(meta.get(v) for v in ['error','capture_error','end_error','export_error','test_rc']),(name,ref)
   rejects=[]
   for path in root.glob('evidence/**/complete.json'):
    if path.stat().st_size==0:rejects.append(path.name);continue
    evidence=read(path)
    if isinstance(evidence,dict)and (evidence.get('ok')is False or evidence.get('cleanup_error')):rejects.append(path.name)
   if item['traceback'] or rejects:ok=False
 else:
  assert not ok,name
 item['success']=ok
 if not ok:failed.append(name)
 a[name]=item;records.append(item);check[category+('_passed' if ok else '_review')]+=1
accepted={}
for name,r in allcases.items():
 prior=r.get('source_job')
 if not prior:continue
 older=allcases[prior]
 if prior.split('/')[0] in ('denseProof22','regularProof22'):
  want='denseCheck20' if prior.startswith('denseProof22/')else 'dnsSerial14'
  assert older['args']==r['args']==['im25','dns_observation','p2s'] and r['env']=={'PG_SUPP':'obs6'} and r['driver']==want
  assert (w/'logs'/('exec-'+prior.split('/')[0]+'-v14.log')).is_file()
 else:assert r['args']==older['args'] and r['env']==older.get('env',{})and r['driver']==older.get('driver','case')
 if name in a and a[name]['success']:
  assert r['start']>=older['end']
  accepted.setdefault(prior,[]).append(name)
covers=[];unverified=[]
for name in sorted(considered):
 if name not in a:continue
 r=allcases[name];args=r['args'];entry=a[name]
 matches=accepted.get(name,[]);good=name if entry['success']else (matches[0] if matches else None)
 if not good:unverified.append(name)
 covers.append(dict(initial_job=name,firmware=args[0],test=args[1],args=' '.join(args[2:]),first_pass=entry['success'],confirmed=bool(good),verified_job=good or '',repeat_jobs=' '.join(matches),first_run=entry['run'],first_manifest_sha256=entry['manifest_sha256'],verified_manifest_sha256=a[good]['manifest_sha256']if good else ''))
table('campaign-coverage',covers)
table('campaign-ledger',records)
print(dict(sorted(check.items())))
print('checked payload indexes',sum(x['payload_index']for x in records),'explicit integrity step',sum(x['integrity_test']for x in records),'zero status anomalies',[x['job']for x in records if x['controller_state']=='passed'and not x['success']])
print('awaiting verification',unverified)
print('additional review',[n for n in failed if n not in considered])
if not early:
 assert not unverified and len(covers)==572
 assert not any(k for k in check if k.endswith(('_queued','_running'))and check[k])
 save('campaign-summary',dict(counts=dict(check),primary=488,clients=84,profile_modes=144,matched=len(covers),retested=sum(not x['first_pass']for x in covers),entries=len(records),runtime_indexes_verified=sum(x['payload_index']for x in records),manifest_index_contents='102 immutable package file digests. The mutable UCI configuration is omitted. An index is a reference to expected payload, not a live integrity test.',authenticated_runtime_checks=sum(x['integrity_test']for x in records),initial_or_repeat_review=failed))
