#!/usr/bin/env python3
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

from baseline import *
import tempfile,tarfile,subprocess,io,shutil
q=Q
os.chdir(B)
os.umask(0o077)
os.environ.update(HOME=str(B/'home'),TMPDIR=str(B/'tmp'),PYTHONDONTWRITEBYTECODE='1')
out=Q/'candidate';keys=B/'keys';pub='proxy-guard-local.pem'
sdk=B/'sdk-25-x86_64/staging_dir/host/bin/apk'
arch='x86_64'
def extract(p):
 if p.suffix=='.ipk':
  with tarfile.open(p)as t,tarfile.open(fileobj=io.BytesIO(t.extractfile('./data.tar.gz').read()))as t2:
   return {m.name.removeprefix('./'):t2.extractfile(m).read()for m in t2 if m.isfile()}
 with tempfile.TemporaryDirectory(dir=B/'tmp')as temp:
  args=[sdk,'--no-network','--keys-dir',keys]
  subprocess.run([*args,'verify',p],check=True)
  subprocess.run([*args,'extract','--no-chown','--destination',temp,p],check=True,capture_output=True)
  return {str(f.relative_to(temp)):f.read_bytes()for f in P(temp).rglob('*') if f.is_file()and 'lib/apk/packages/' not in str(f)}
def run(tool,*args):
 subprocess.run([sys.executable,'-B',B/'src/tools'/(tool+'.py'),'--arch',arch,*args],check=True)
def sign():
 m=verify();print('verified',len(m),'source files',expected,flush=True)
 raw=content()
 manifest={}
 dest={}
 files=[]
 for version,ext in (('24','ipk'),('25','apk')):
  base=B/('sdk-'+version+'-x86_64')
  stage=next((base/'build_dir').glob('target-*/luci-app-proxy-guard-2.0.1'))
  built=stage/'.pkgdir'/pkg
  tool=next((base/'staging_dir').glob('toolchain-*/bin/*musl-strip'))
  native_dir=B/('native-'+ext);native_dir.mkdir(exist_ok=True)
  assert {str(f.relative_to(built))for f in built.rglob('*')if f.is_file()}==set(raw)|set(native)
  for p,k in raw.items():
   assert (built/p).read_bytes()==k,p
  data=raw.copy()
  for p in native:
   target=native_dir/P(p).name
   assert (built/p).read_bytes()==(stage/target.name).read_bytes()
   subprocess.run([tool,'--strip-unneeded','-o',target,built/p],check=True)
   data[p]=target.read_bytes()
   assert data[p].startswith(b'\x7fELF') and _lab_os.fsencode(_lab_root + '/') not in data[p]
   print('compiled',ext,p,len(data[p]),sha(data[p]))
  d=B/('out-'+ext)
  dest[ext]=d
  opts=['--apk-tool',sdk,'--keys-dir',keys,'--sign-key',B/'private/qa.pem']if ext=='apk'else[]
  run('build_'+ext,'--output',d,'--native',native_dir,*opts)
  f=next(d.glob('*.'+ext))
  if ext=='ipk':run('test_sdk_staging','--native',native_dir,'--packages',d)
  else:run('test_apk_artifacts','--native',native_dir,'--ipks',dest['ipk'],'--apks',d,'--keys-dir',keys,'--apk-tool',sdk)
  extracted=extract(f)
  assert data==extracted and ui(extracted)==ui(raw)
  assert ''.join(f'{h}  /{p}\n'for p,h in ui(extracted).items())==(C/'build201-ui.sha256').read_text()
  print(f.name,len(extracted),'installed payload files verified, including JS 4, LMO 5, event 1')
  manifest[ext]={k:sha(v) for k,v in sorted(extracted.items())}
  files.append(f)
 assert verify()==m
 (C/'build201-payload.json').write_text(json.dumps(manifest,indent=2)+'\n')
 assert not list(out.iterdir())
 for f in files+[keys/pub]:shutil.copyfile(f,out/f.name)
 items={f.name:sha(f.read_bytes())for f in sorted(out.iterdir())}
 assert len(items)==3
 (out/'SHA256SUMS').write_text(''.join(f'{v}  {k}\n'for k,v in items.items()))
 subprocess.run(['sha256sum','-c','SHA256SUMS'],cwd=out,check=True)
 digest=sha((out/'SHA256SUMS').read_bytes())
 info=json.dumps(dict(sha=digest,items=items),indent=2)+'\n'
 (C/'r2.json').write_text(info)
 print(info)
if __name__=='__main__':sign()
