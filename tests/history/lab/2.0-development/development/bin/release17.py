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

final=o/'gnu17-set';source=read(o/'gnu17-set.json')
assert source['source_digest']==source['snapshot_digest']=='38fd883466bd15ba4fa7c2bd036ce53db6791a5a222426f4625217b12e41e108' and not source['test_updates']
assert source['manifest_sha256']==sha(final/'SHA256SUMS')=='9588a5be9dc3a5f8685c09298fef3866c392dd04f3c22c2a352c4ca1c9c7cec8'
earlier=read(o/'release-b.json');assert earlier['source_digest']=='a626f9d3bbbee27703a9ed6ba1522ff9bb97924e9f13e8c1b3d3a2967905f18d'
assert {k for k,h in source['files'].items()if earlier['files'].get(k)!=h}=={'package/src/Makefile'}
mk=P('package/src/Makefile')
assert (w/'build/src-v13'/mk).read_bytes().replace(b'-std=gnu11',b'-std=gnu17')==(w/'src'/mk).read_bytes()
assert sha(w/'src'/mk)==sha(w/'build/rebuild-v13d/src'/mk)==source['files'][str(mk)]
rows=[]
for mode in ('gnu17','c17'):
 d=w/'build'/('compare-std-v13b-'+mode)
 observations=read(d/'comparisons.json')
 assert len(observations)==30 and all(t['compiled']for t in observations)
 assert sum(v['identical']for v in observations)==(30 if mode=='gnu17'else 22)
 for v in observations:
  key=v['target'];item=v['binary']
  assert v['baseline_sha256']==sha(w/'builds'/('C-'+key)/'stripped'/item)
  assert v['rebuild_sha256']==sha(d/key/(item+'.stripped'))
  if not v['identical']:assert key[3:].startswith('aarch64') and item=='proxy-guard-core' and mode=='c17'
  rows.append(v)
 for r in table_rows:
  assert re.findall('-std=([a-z0-9]+)',(d/(r['target']+'.log')).read_text())==[mode]*11
table('dialect-comparison',rows)
sdk=[]
for v in table_rows:
 key=v['target'];rev,arch=key.split('-',1)
 from_archive=w/'build/rebuild-v13d'
 assert sha(from_archive/'pkg'/key/v['package'])==sha(final/v['package'])==v['gnu17_sha256']
 for f in (from_archive/('C-'+key)/'stripped').iterdir():
  assert sha(f)==sha(w/'build/check-recipe-v13d'/key/(f.name+'.stripped'))==sha(proof/('C-'+key)/'stripped'/f.name)
 build='24.10.8'if rev=='24'else'25.12.6'
 m=w/'build'/('sdk17-'+key)/'package/luci-app-proxy-guard/src/Makefile'
 assert sha(m)==sha(w/'src'/mk)
 paths=[w/'logs'/('sdk17-'+build+'-'+arch+'.log'),from_archive/('C-'+key)/'build.log',w/'build/check-recipe-v13d'/(key+'.log')]
 for log in paths:
  assert re.findall('-std=([a-z0-9]+)',log.read_text())==['gnu17']*11,log
 sdk.append(dict(target=key,sdk_version=build,standard='gnu17',compilations=11,makefile_sha256=sha(m),sdk_log_sha256=sha(paths[0]),archive_rebuild_log_sha256=sha(paths[1]),makefile_rebuild_log_sha256=sha(paths[2])))
table('gnu17-compilers',sdk)
save('gnu17-verification',dict(native_dialect='gnu17',mode_compile_comparisons=len(rows),official_sdk_targets=len(sdk),source_digest=source['source_digest'],before_standard_edit=earlier['source_digest'],isolated_dialect_change='package/src/Makefile',released_sha256sums=source['manifest_sha256'],equal_unpacked_files=30,equal_installers=len(table_rows),installation_media_checked=sum(q['images_checked']for q in table_rows),toolchain_compilations_per_build=110,iso_c17_experimental_differences=8))
print('GNU17 archive, SDK and image matches confirmed')
