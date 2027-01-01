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


assert w.name=='verified17' and sha(release/'SHA256SUMS')=='e5b62fd1cce48e13e0a2ad3fbd0b4c9e5219c68fc4542e81b1532b18c63c5077'
rows=[];base={}
for lab,group,ids in [('steady17','receipt24e',[0]),('ship17','receipt25b',[1]),('verified17','receipt26a',range(8))]:
 out=w.parent/lab/'artifacts/v14'
 j=read(out/'campaigns'/group/'progress.json')
 for i in ids:
  rec=j[i];d=out/'runs'/rec['ref'];e=d/'evidence';m=read(d/'manifest.json');fw=m['fw']
  assert fw==rec['args'][0]and m['integrity_rc']==0 and m['kvm']['enabled'] and m['stopped'] and m['status']==0 and not m.get('capture_error') and not m.get('export_error')
  if lab=='verified17':assert m['powered_off']
  events={r['stage']:r for r in map(json.loads,(e/'receipt-types.jsonl').read_text().splitlines())}
  saved=events['before-enable']['confirmed'];trial=events['pending']['candidate'];current=events['before-uninstall']['active']
  first=events['first-uninstall'];last=events.get('after-uninstall')
  assert len({saved,trial,current})==3 and saved==events['before-uninstall']['confirmed']
  info=log(e,'uninstall-stdout')
  if lab=='steady17':
   assert rec['state']=='review' and not m['ok'] and not last
   assert first['active']==saved and 'prerm script failed' in info
   outcome='latest edit reverted after opkg rejected removal'
  elif lab=='ship17':
   assert rec['state']=='review' and not m['ok'] and last['active']==current and last['confirmed']==saved
   assert 'exited with error' in info and read(e/'retained.json')['removal_status']==0
   outcome='apk reported success despite script failure and leftover backup'
  else:
   assert rec['state']=='passed' and m['ok'] and last and not last['pending']and not last['confirmed']
   assert first['active']==current==last['active']
   assert read(e/'retained.json')['removal_status']==0
   assert 'exited with error' not in info
   outcome='latest edit retained and uninstall verified'
  if lab!='verified17':base[fw]=(saved,trial,current)
  elif fw in base:assert base[fw]==(saved,trial,current)
  files=out/'gnu17-set'
  q=next(files.glob('*x86_64.'+('ipk'if fw.endswith('24')else'apk')))
  rows.append(dict(firmware=fw,shutdown_confirmed=m.get('powered_off',False),case=group+'/%03d'%i,version='2.0.0-r1',installer_sha256=sha(q),release_sha256sums_sha256=sha(files/'SHA256SUMS'),retest=lab=='verified17',newer_edit_kept=first['active']==current,backup_after_uninstall=bool(last['confirmed']) if last else 'incomplete',outcome=outcome,run=d.name,manifest_sha256=sha(d/'manifest.json'),events_sha256=sha(e/'receipt-types.jsonl'),pkg_log_sha256=sha(e/'uninstall-stdout.log')))
table('uninstall-before-after',rows)
assert len(rows)==10 and len(base)==2
print('PASS two failures compared with eight verified reruns')
