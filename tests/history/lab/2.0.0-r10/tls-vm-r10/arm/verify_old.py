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

import hashlib,io,json,tarfile,tempfile,shutil,subprocess
from pathlib import Path
base=Path('../old')
digest=lambda data:hashlib.sha256(data).hexdigest()
assert digest((base/'SHA256SUMS').read_bytes())=='f717d034ac2ff3aef591e962ec6727f35b249ba35a01f453c34a469bdc9a7d82'
checks={name:h for h,name in (l.split()for l in (base/'SHA256SUMS').read_text().splitlines())}
apk=Path((_lab_root + '/tmp/lab-base/builds/25-x86-64/staging_dir/host/bin/apk'))
ref=json.loads(Path('reference.json').read_text())
expected=Path('../src/package/root/etc/config/proxy_guard').read_bytes()
results={}
with tempfile.TemporaryDirectory(dir='tmp',prefix='old-') as t:
 root=Path(t).resolve();keys=root/'keys';keys.mkdir()
 verify=base/'proxy-guard-local.pem'
 assert digest(verify.read_bytes())==checks[verify.name]
 shutil.copy2(verify,keys)
 for cpu in ('generic','cortex-a53','cortex-a72','cortex-a76'):
  arch='aarch64_'+cpu
  for fmt in ('ipk','apk'):
   p=next(base.glob('*_'+arch+'.'+fmt));b=p.read_bytes()
   assert digest(b)==checks[p.name]
   if fmt=='ipk':
    with tarfile.open(fileobj=io.BytesIO(b))as z:
     with tarfile.open(fileobj=io.BytesIO(z.extractfile('./data.tar.gz').read()))as data:
      files={q.name.removeprefix('./'):data.extractfile(q).read() for q in data if q.isfile()}
   else:
    tmp=root/arch;tmp.mkdir()
    for args in (['verify',p],['extract','--no-chown','--destination',tmp,p]):
     subprocess.run([apk,'--no-network','--keys-dir',keys,*args],check=True)
    files={str(f.relative_to(tmp)):f.read_bytes() for f in tmp.rglob('*') if f.is_file()}
   so='usr/lib/lua/proxy_guard_native.so'
   assert b'libcurl.so.4' in files[so] and digest(files[so])!=ref[fmt+'-'+arch][so]
   results[fmt+'-'+arch]=dict(package=p.name,package_sha256=digest(b),old_native=digest(files[so]),new_native=ref[fmt+'-'+arch][so],default_config_equal=files['etc/config/proxy_guard']==expected)
   print('verified',fmt,arch,'old libcurl.so.4 dependency, config equal',results[fmt+'-'+arch]['default_config_equal'])
Path('old-reference.json').write_text(json.dumps(results,indent=2)+'\n')
