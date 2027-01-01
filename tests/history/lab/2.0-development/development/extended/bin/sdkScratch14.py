if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,subprocess as sp,tempfile,hashlib,sys,shutil,json
w=P.cwd()
assert str(w)==os.environ['W']and w==P(os.environ['PRIOR'])/'opt/core17'
ver,arch,file=sys.argv[1:]
assert ver in ('24','25') and arch in 'x86_64 aarch64_generic aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76'.split()
src=P(file)
assert src.parent==w/'cache'and src.resolve().parent==P(os.environ['PRIOR'])/'cache'
target=w/'build'/('sdk17-'+ver+'-'+arch)
assert not target.exists() and not target.is_symlink()
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
with tempfile.TemporaryDirectory(prefix='sdk-',dir=w/'tmp')as tmp:
 scratch=P(tmp)/'tree'
 env=dict(os.environ,SDK14_DIR=str(scratch))
 sp.run(['bash','lab/individual14',ver,arch,str(src)],check=True,env=env)
 assert scratch.is_dir() and not scratch.is_symlink() and scratch.resolve()==scratch
 result=list((scratch/'bin').rglob('luci-app-proxy-guard*.'+('ipk'if ver=='24'else'apk')))
 assert len(result)==1
 product,=result
 assert product.is_file() and not product.is_symlink()
 target.mkdir()
 for item in ['.config','no-external/blocked','package/luci-app-proxy-guard',product.relative_to(scratch)]:
  a,b=scratch/item,target/item
  b.parent.mkdir(exist_ok=True,parents=True)
  assert not a.is_symlink()
  if a.is_dir():
   assert not any(p.is_symlink()for p in a.rglob('*'))
   shutil.copytree(a,b)
   sp.run(['diff','-qr',str(a),str(b)],check=True)
  else:
   shutil.copy2(a,b)
   assert sha(a)==sha(b)
 data=dict(version=ver,target=arch,sdk=src.name,sdk_sha256=sha(src),compiled_file=product.name,compiled_sha256=sha(product),staged_config=sha(target/'.config'))
 (target/'trial.json').write_text(json.dumps(data,indent=2))
 print(json.dumps(data))
