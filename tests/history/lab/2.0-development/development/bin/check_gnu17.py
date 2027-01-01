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

import subprocess as sp
proof=w/'build/rebuild-v13c'
selection={'x86_64':'','aarch64_generic':'g','aarch64_cortex-a53':'a53','aarch64_cortex-a72':'a72','aarch64_cortex-a76':'a76'}
table_rows=[]
for label,short in selection.items():
 for rev in ('24','25'):
  key=rev+'-'+label;ext='ipk' if rev=='24' else 'apk'
  new,=(proof/'pkg'/key).glob('*.'+ext)
  c=proof/('C-'+key)
  log=c/'build.log'
  assert re.findall('-std=([a-z0-9]+)',log.read_text())==['gnu17']*11
  cleaned=sorted((c/'stripped').iterdir())
  assert len(cleaned)==3
  assert all(sha(f)==sha(w/'builds'/('C-'+key)/'stripped'/f.name)for f in cleaned)
  blob=new.read_bytes()
  assert blob==(o/'release-b'/new.name).read_bytes()==(o/'final-set'/new.name).read_bytes()
  disks=[w/'vm/base'/('arm-'+rev+'-v13'+short+'.raw')]if short else[w/'vm/base'/('driver-'+rev+'-v13.raw'),w/'vm/v13/base'/('driver-'+rev+'-v13b.raw')]
  for disk in disks:
   content=sp.check_output(['debugfs','-R','cat /'+new.name,disk],stderr=sp.DEVNULL)
   assert content==blob,(disk,len(content),len(blob))
  table_rows.append(dict(target=key,format=ext.upper(),package=new.name,bytes=len(blob),native_files=len(cleaned),gnu17_compilations=11,identical=True,images_checked=len(disks),image_payload_sha256=hashlib.sha256(content).hexdigest(),gnu17_sha256=sha(new),compile_log_sha256=sha(log)))
print(len(table_rows),'identical packages',sum(t['images_checked'] for t in table_rows),'images',sum(t['native_files'] for t in table_rows),'binaries')
table('gnu17-package-comparison',table_rows)
