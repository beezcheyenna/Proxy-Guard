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

import io,subprocess as sp,tarfile
def ipk(p):
 with tarfile.open(p)as a:
  top={P(q.name).name:a.extractfile(q).read() for q in a if q.isfile()}
 assert set(top)=={'data.tar.gz','debian-binary','control.tar.gz'}
 with tarfile.open(fileobj=io.BytesIO(top.pop('control.tar.gz')))as b:
  ctl={P(q.name).name:(b.extractfile(q).read(),q.mode)for q in b if q.isfile()}
 return top,ctl
def apk(p):
 return json.loads(sp.check_output([os.environ['apk'],'adbdump','--format','json',str(p)]))
def H(blob):return hashlib.sha256(blob).hexdigest()


partial=os.getenv('INTERIM')=='1'
packsha=sha(release/'SHA256SUMS')
assert packsha=='e5b62fd1cce48e13e0a2ad3fbd0b4c9e5219c68fc4542e81b1532b18c63c5077'
assert w.name=='verified17'
firm=['ow24','ow25','im24','im25','is24','is25']
scenarios=['accepted','custom','initial','superseded','reinstall']
expected=set(itertools.product(firm,scenarios));hits=set();records=[];faults=[];active=0
commands={'receipt26a':'preserveFollow26','receipt26b':'preserveProof24','lifecycle26a':'bootlegacy12'}
for g in (o/'campaigns').glob('retryRetention26*/progress.json'):
 tag=g.parent.name
 commands[tag]={'x':'preserveFollow26','c':'preserveProof24','l':'bootlegacy12'}[tag[16]]
for group,fixture in commands.items():
 for row in read(o/'campaigns'/group/'progress.json'):
  if row['state'] in ('queued','running'):
   active+=1;continue
  key=group+'/%03d'%row['index'];fw=row['args'][0]
  assert row['args']==[fw,'legacy_lifecycle','pws']
  if row['state']!='passed':
   faults.append([key,fw,row.get('ref')]);continue
  d=o/'runs'/row['ref'];m=read(d/'manifest.json');e=d/'evidence'
  assert m['fw']==fw and m['test']=='legacy_lifecycle' and m['id']==d.name and m['tester_sha256']==sha(w/'opt/proto'/(fixture+'.py'))
  assert m['ok'] and m['stopped'] and m['status']==0 and m['powered_off'] and not row['rc'] and not m.get('capture_error') and not m.get('export_error') and m['integrity_rc']==0 and m['kvm']['enabled']
  package=next(release.glob('*x86_64.'+('apk'if fw.endswith('25')else'ipk')))
  proof=e/('legacy-reinstall.json' if fixture=='bootlegacy12' else 'retained.json')
  val=read(proof);kind=val.get('kind','reinstall')
  assert (fw,kind) in expected
  assert sha(package)==val.get('archive_sha256',val.get('sha256'))
  retry=False;outcome='';init=0;tt=log(e,'test')
  if kind=='reinstall':
   assert fixture=='bootlegacy12' and val['source_sha256']==sha(w/'src/tests/vm_boot_guard.py')
   assert val['sha256_verified'] and val['files']==103 and val['initial_config_checks']>=4 and len(val['checks'])==2
   assert val['signed_apk']==fw.endswith('25') and 'PASS boot-guard lifecycle assertions' in tt
   assert 'exited with error' not in tt and 'ERROR:' not in tt
   outcome='confirmed preserved, fresh reinstall verified'
  else:
   assert m['proof_kind']==kind
   v=val;seq=[json.loads(x)for x in (e/'receipt-types.jsonl').read_text().splitlines()]
   assert seq[0]['stage']=='before-enable' and seq[0]['confirmed']==v['baseline'] and v['before'] in seq and v['before']['stage']=='before-uninstall'
   assert v['removal_status']==0 and 'PASS uninstall receipts and filesystem match' in tt
   assert seq[-1]==v['after'] and not seq[-1]['pending'] and not seq[-1]['confirmed'] and seq[-1]['active']==v['found']
   assert v['before']['pending']==(kind!='accepted')
   if kind=='accepted':
    assert v['found']==v['expected']==v['before']['confirmed']==v['trial'] and v['trial']!=v['pristine']
    outcome='confirmed edit retained'
   else:
    assert seq[1]['pending']and seq[1]['phase']=='confirming' and seq[1]['candidate']==v['trial']and seq[1]['previous']==v['baseline']
    if kind=='initial':
     assert v['expected']==v['baseline']==v['pristine'] and v['found'] in (v['pristine'],None)
     outcome='factory default retained' if v['found']else 'unmodified factory default removed'
    if kind=='custom':
     assert v['expected']==v['found']==v['baseline'] and v['baseline']!=v['pristine']
     outcome='last confirmed custom configuration restored'
    if kind=='superseded':
     assert fixture=='preserveFollow26' and v['expected']==v['found']==v['before']['active'] and v['expected'] not in (v['trial'],v['baseline'],v['pristine'])
     assert v['before_edit'] in ('blocked','allowing') and v['phase']=='unverified'
     first=v['first_attempt'];assert first==read(e/'attempt-order.json')and first['first_retained']
     assert next(x for x in seq if x['stage']=='first-uninstall')['active']==v['expected']
     init=first['first_exit'];retry=first['retried']
     if retry:
      assert init==255 and first['first_installed'] and v['package_manager']=='opkg'
      assert 'prerm' in log(e,'uninstall-stdout') and 'failed'in log(e,'uninstall-stdout')
      latest=next(x for x in seq if x['stage']=='newer-confirmed')
      assert not latest['pending'] and latest['confirmed']==latest['active']==v['expected']
     else:assert init==0 and not first['first_installed']
     outcome='newer edit retained across retry'if retry else 'newer edit retained'
   final=log(e,'retry-stdout' if retry else 'uninstall-stdout')
   assert 'ERROR:'not in final and 'exited with error' not in final and 'prerm script failed'not in final
  hits.add((fw,kind))
  records.append(dict(case=key,firmware=fw,scenario=kind,run=m['id'],manager='apk' if fw.endswith('25')else 'opkg',first_exit=init,confirmed_retry=retry,outcome=outcome,installer_sha256=sha(package),test_sha256=m['tester_sha256'],receipt_sha256=sha(proof),manifest_sha256=sha(d/'manifest.json')))
assert len({r['run'] for r in records})==len(records)
if records:table('uninstall-regression',records)
res=dict(sha256sums=packsha,passed_attempts=len(records),passed_distinct=len(hits),target=len(expected),missing=sorted(expected-hits),additional_attempts=len(records)-len(hits),in_progress=active,unsuccessful=faults,firmware_passes=dict(collections.Counter(r['firmware'] for r in records)),by_case=dict(collections.Counter(r['scenario']for r in records)),retry_after_conflict=sum(r['confirmed_retry']for r in records))
save('uninstall-regression',res)
print('PASS',len(records),'verified attempts,',len(hits),'distinct,',active,'pending,',len(faults),'failed')
if not partial:assert not active and hits==expected and len(records)>=32
