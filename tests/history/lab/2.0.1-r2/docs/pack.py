if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,sys,shutil,subprocess as sp,tarfile,tempfile,hashlib,json
base=P.cwd()
origin=base.parent/'2.0.1'
os.umask(0o077);assert os.getuid()!=0
def run(*a,**kw):sp.run([str(x) for x in a],check=True,**kw)
def h(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def read(f):return {line[66:]:line[:64] for line in f.read_text().splitlines()}
def collect(d):return {k.relative_to(d).as_posix():h(k) for k in d.rglob('*') if k.is_file()}
src_tar=base/'proxy-guard-source-2.0.1-r2.tar.gz'
assert h(src_tar)=='20162876dc369d512a68be181a1f28ee23336a85ad1f6772b606ade108e2aa2c'
assert h(origin/'source.sha256')=='33c4b80347d2144991b1ffbaf08e9b639afc52d24771dbc9f2c9e1c4b7da246e'
orig=read(origin/'source.sha256')
raw=read(base/'public.sha256')
native=lambda m:{k:v for k,v in m.items() if k.startswith('package/src/') or k in ['package/Makefile','tools/build_apk.py','tools/build_ipk.py']}
assert native(orig)==native(raw)
tested=json.loads((base/'tested-x86.json').read_text())
old=json.loads((base/'readback.json').read_text())['groups']['initial']['packages']
with tempfile.TemporaryDirectory(dir=base,prefix='pack-') as tmp:
 work=P(tmp); os.environ.update(HOME=str(work),TMPDIR=str(work),PYTHONDONTWRITEBYTECODE='1')
 with tarfile.open(src_tar) as t:t.extractall(work,filter='data')
 src=work/'Proxy-Guard-2.0.1'
 assert collect(src)==raw
 run(sys.executable,'-B','tools/check_docs.py',cwd=src)
 for f in ['test_sdk_staging.py','test_apk_artifacts.py']:
  assert h(base/f)==orig['tools/'+f]
  shutil.copyfile(base/f,src/'tools'/f)
 tools=src/'tools';sys.path.insert(0,str(tools))
 import build_ipk as builder
 key=work/'qa.pem'; keys=work/'keys';keys.mkdir()
 pub=keys/'proxy-guard-local.pem'
 result=work/'verification';result.mkdir()
 run('openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:3072','-out',key,stderr=sp.PIPE)
 run('openssl','pkey','-in',key,'-pubout','-out',pub)
 shutil.copy2(pub,result/pub.name);shutil.copy2(src_tar,result/src_tar.name)
 for arch in builder.ARCHES:
  apk=origin/'sdk-25-x86_64/staging_dir/host/bin/apk'
  for rel,fmt in [(24,'ipk'),(25,'apk')]:
   name,record=next((n,r) for n,r in old.items() if r['arch']==arch and r['format']==fmt)
   ndir=origin/'out'/(str(rel)+'-'+arch)/'native'
   assert collect(ndir)=={P(name).name:v for name,v in record['elf'].items()}
   dest=work/f'{rel}-{arch}'
   args=['--arch',arch,'--native',ndir]
   signing=['--apk-tool',apk,'--keys-dir',keys,'--sign-key',key] if rel==25 else []
   run(sys.executable,'-B',tools/('build_'+fmt+'.py'),'--output',dest,*args,*signing)
   if rel==24:
    ipks=dest
    run(sys.executable,'-B',tools/'test_sdk_staging.py','--packages',dest,*args)
   else:
    run(sys.executable,'-B',tools/'test_apk_artifacts.py','--apk-tool',apk,'--keys-dir',keys,'--ipks',ipks,'--apks',dest,*args)
   hashes=json.loads((dest/'files.json').read_text())['luci-app-proxy-guard']['files']
   assert len(hashes)==105
   assert all(hashes[n]==v for n,v in record['elf'].items())
   if arch=='x86_64': assert hashes==tested[fmt]
   shutil.copyfile(dest/name,result/name)
   print('VERIFIED',name,'105 files',h(result/name),flush=True)
 key.unlink()
 assert len(collect(result))==12
 (result/'SHA256SUMS').write_text(''.join(f'{v}  {k}\n' for k,v in sorted(collect(result).items())))
 run('sha256sum','-c','SHA256SUMS',cwd=result)
 assert not (base/'verification').exists()
 result.rename(base/'verification')
 print('PACKAGE MANIFEST',h(base/'verification/SHA256SUMS'))
