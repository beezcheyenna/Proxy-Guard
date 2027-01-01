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

import json,hashlib,subprocess,tarfile,os,io,shutil,sys,tempfile
from pathlib import Path as P
q=P.cwd()
old=P((_lab_root + '/projects/2.0.0-r8'))/'candidate'
leg=P((_lab_root + '/tmp/lab-base'))
sdk=leg/'builds/25-x86-64/staging_dir/host/bin/apk'
pub='proxy-guard-local.pem'
keys=q/'keys';keys.mkdir(exist_ok=True)
out=q/'candidate'
b=q/'build';b.mkdir(exist_ok=True)
os.environ.update(PYTHONDONTWRITEBYTECODE='1',TMPDIR=str(b))
sha=lambda f:hashlib.sha256(f.read_bytes()).hexdigest()
assert sha(old/'SHA256SUMS')=='3a914d11e39014d21b255a8e81ffc795aed5743a7e8ced2789c5ccec64990a52'
subprocess.run(['sha256sum','-c','SHA256SUMS'],cwd=old,check=True)
for d in [keys,out]:shutil.copy2(old/pub,d/pub)
perm={'usr/libexec/proxy-guard-core','usr/lib/lua/proxy_guard_native.so','usr/lib/ucode/proxy_guard_observe.so'}
diff={'usr/lib/proxy-guard/core.lua',*['www/luci-static/resources/'+n for n in ['proxy_guard_setup.js','view/proxy-guard/overview.js','view/proxy-guard/raw.js']]}
def extract(p):
 if p.suffix=='.ipk':
  with tarfile.open(p)as t,tarfile.open(fileobj=io.BytesIO(t.extractfile('./data.tar.gz').read()))as t2:
   return {m.name.removeprefix('./'):t2.extractfile(m).read()for m in t2 if m.isfile()}
 with tempfile.TemporaryDirectory(dir=b)as temp:
  args=[sdk,'--no-network','--keys-dir',keys]
  subprocess.run([*args,'verify',p],check=True,stdout=subprocess.DEVNULL)
  subprocess.run([*args,'extract','--no-chown','--destination',temp,p],check=True,capture_output=True)
  return {str(f.relative_to(temp)):f.read_bytes()for f in P(temp).rglob('*') if f.is_file()and 'lib/apk/packages/' not in str(f)}
for arch in ['x86_64','aarch64_generic','aarch64_cortex-a53','aarch64_cortex-a72','aarch64_cortex-a76']:
 with open(q/'checks'/(arch+'.log'),'w')as log:
  def run(tool,*args):subprocess.run([sys.executable,'-B',q/'src/tools'/(tool+'.py'),'--arch',arch,*args],check=True,stdout=log)
  loc={}
  for ext in ['ipk','apk']:
   orig=next(old.glob('*_'+arch+'.'+ext))
   data=extract(orig);assert len(data)==103
   native=b/('native-'+ext+'-'+arch);native.mkdir(exist_ok=True)
   for k in perm:(native/P(k).name).write_bytes(data[k])
   dest=b/(ext+'-'+arch)
   loc[ext]=dest
   opt=['--apk-tool',sdk,'--keys-dir',keys,'--sign-key',leg/'keys/v2.pem'] if ext=='apk' else []
   run('build_'+ext,'--output',dest,'--native',native,*opt)
   new=next(dest.glob('*.'+ext))
   after=extract(new)
   assert set(after)==set(data) and {k for k in data if data[k]!=after[k]}==diff
   assert data['usr/lib/proxy-guard/core.lua'].replace(b'M.PACKAGE_RELEASE = 8',b'M.PACKAGE_RELEASE = 9')==after['usr/lib/proxy-guard/core.lua']
   for k in set(after)-perm:
    assert after[k]==(q/'src/package/root'/k).read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.0 (r9)'),k
   print('PASS',new.name,'103 files, 99 unchanged with 3 original native ELFs, 4 changed UI/version',file=log)
   shutil.copy2(new,out/new.name)
  run('test_sdk_staging','--native',b/('native-ipk-'+arch),'--packages',loc['ipk'])
  run('test_apk_artifacts','--native',b/('native-apk-'+arch),'--ipks',loc['ipk'],'--apks',loc['apk'],'--keys-dir',keys,'--apk-tool',sdk)
  print('validated',arch,flush=True)
m={f.name:sha(f)for f in sorted(out.iterdir()) if f.is_file()and f.name!='SHA256SUMS'}
assert len(m)==12
(out/'SHA256SUMS').write_text(''.join(h+'  '+n+'\n'for n,h in m.items()))
subprocess.run(['sha256sum','-c','SHA256SUMS'],cwd=out,check=True)
digest=sha(out/'SHA256SUMS')
(q/'checks/r9.json').write_text(json.dumps(dict(sha=digest,items=m),indent=2))
print('SHA256SUMS',digest)
