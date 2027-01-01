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


import datetime
assert w.name=='verified17' and sha(release/'SHA256SUMS')=='e5b62fd1cce48e13e0a2ad3fbd0b4c9e5219c68fc4542e81b1532b18c63c5077'
src=read(o/'gnu17-set.json')
assert src['source_digest']==src['snapshot_digest']=='b28b934d1fc9ee6907a03d6982c3df863ac42feac6f7117ebf7cf6318f764526'
other=w.parent/'ga17'
pair=other/'artifacts/v14/gnu17-set'
assert len(list(pair.iterdir()))==len(list(release.iterdir()))==13
for q in release.iterdir():assert sha(q)==sha(pair/q.name)
assert 'contracts OK' in log(other/'logs','ship29-v14')
assert read(pair.parent/'gnu17-set.json')['source_digest']==src['source_digest']
assert '9 postinst cases, unexpected 0' in log(w/'logs','postinst-v14')
assert 'archive OK' in log(w/'logs','ship28-v14')
assert 'packaging verified' in log(w/'logs','ship28-v14')
assert (other/'logs/contracts-v14.log').read_text().splitlines()==['signatures-passed','abi-passed']
checks=[]
for rel in (24,25):
 for arch in ('x86_64','aarch64_generic','aarch64_cortex-a53','aarch64_cortex-a72','aarch64_cortex-a76'):
  key=str(rel)+'-'+arch
  suf='.apk' if rel==25 else '.ipk'
  p=next(release.glob('*_'+arch+suf))
  assert sha(p)==sha(w/'pkg'/key/p.name)
  f=w/'builds'/('C-'+key)/'build.log'
  c=[l for l in f.read_text().splitlines()if '-std=gnu17' in l];assert len(c)==11
  assert 'PASS 376 native signature comparisons' in log(w/'build/sig-v14',key)
  assert 'PASS '+key+' ' in log(other/'logs','abi-'+str(rel)+'-v14')
  assert 'PASS '+key+' Makefile preparation and compile match all 3 shipping binaries' in log(w/'logs','recipe-v14d')
  assert 'PASS '+p.name in log(w/'logs','packall-v14-verify_payload.py')
  native=w/'builds'/('C-'+key)/'stripped'
  for binary in ['proxy-guard-core','proxy_guard_native.so','proxy_guard_observe.so']:assert sha(native/binary)==sha(other/native.relative_to(w)/binary)
  checks.append(dict(target=key,filename=p.name,bytes=p.stat().st_size,sha256=sha(p),standard='gnu17',compile_commands=len(c),build_log_sha256=sha(f),core_sha256=sha(native/'proxy-guard-core'),lua_module_sha256=sha(native/'proxy_guard_native.so'),ucode_module_sha256=sha(native/'proxy_guard_observe.so'),signature_comparisons=376,abi_passed=True,rebuilt_from_source=True))
table('build-verification',checks)
assert len(checks)==10
rec=log(w/'logs','recipe-v14d').splitlines()
bad=[l.split()[-1]for l in rec if l.startswith('PASS unsupported target rejected')]
assert len(bad)>=3
units=[]
for name in ['ui_test','setup_ui_test','ow24-luci','ow25-luci']:
 f=o/'unit'/(name+'.log')
 assert 'PASS' in f.read_text() and 'FAIL' not in f.read_text()
 units.append({'name':name,'passed':True,'log_sha256':sha(f)})
table('luci-unit',units)
tests=[]
for fw in ['ow24','ow25','im24','im25','is24','is25']:
 for typ in ['guard','probe']:
  d=read(w/'vm/v14/prepared'/(fw+'-'+typ+'.json'))
  assert d['fw']==fw and d['kvm']['enabled'] and d['ok'] and d['status']==0 and d['powered_off'] and d['stopped']
  tests.append(dict(firmware=fw,stage=typ,run=d['id'],passed=True,manifest_sha256=sha(w/'vm/v14/prepared'/(fw+'-'+typ+'.json'))))
table('firmware-checks',tests)
save('build-verification',dict(sha256sums=sha(release/'SHA256SUMS'),source_digest=src['source_digest'],packages=len(checks),recompiled_native_files=30,compiler_dialect='gnu17',compile_commands=sum(k['compile_commands'] for k in checks),architectures_unsupported_verified=bad,abi_targets=10,abi_from_identical_rebuild=True,release_artifacts_identical=13,signature_comparisons=3760,post_install_tests=9,unit_logs=4,vm_boot_checks=12,physical_devices=0))
print('PASS 10 builds, ABI, 6 firmware variants and 4 UI checks')
