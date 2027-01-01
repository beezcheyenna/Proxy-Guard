"""Check frozen r10 payload bytes, versions and manifests. No rebuilding or installation."""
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

from pathlib import Path as P
import subprocess,io,json,sys,hashlib,tarfile,tempfile,shlex,os
keys=P('keys').absolute()
apk=P((_lab_root + '/tmp/lab-base/builds/25-x86-64/staging_dir/host/bin/apk'))
cand=P('../../candidate').absolute()
def digest(b):return hashlib.sha256(b).hexdigest()
def hashfiles(path):return {str(p.relative_to(path)):digest(p.read_bytes()) for p in path.rglob('*') if p.is_file()}
def run(*args,**kwargs):
 print(shlex.join(map(str,args)),flush=True)
 return subprocess.run(args,check=True,**kwargs)
assert __debug__ and not os.geteuid()==0
assert digest((cand/'SHA256SUMS').read_bytes())=='861581c8aec3345df4637b13d4ec13640c1cfc77ede28619cef6122509e6079d'
assert digest(next(cand.parent.glob('*internal.tar.gz')).read_bytes())=='093321ace03d1d5a6133ae88c8fcd5eb564caa88f3103117dc6517e27bc95a13'
manifest={ln.split()[1]:ln.split()[0] for ln in (cand/'SHA256SUMS').read_text().splitlines()}
assert len(manifest)==12 and all(digest((cand/p).read_bytes())==h for p,h in manifest.items())
assert hashfiles(keys)=={'proxy-guard-local.pem':manifest['proxy-guard-local.pem']}
internal=hashfiles(P('src'));public=hashfiles(P('public'))
assert len(internal)==389 and internal==json.loads(P('mac.json').read_text())['expected'] and len(public)==261
assert internal==hashfiles(P('../../src'))
assert {f for f in public if f.startswith('tests/')}=={'tests/passwall-log-legacy.json','tests/passwall_log_corpus.json'}
assert public.items()<=internal.items(),[p for p,h in public.items() if internal.get(p)!=h]
print('PASS entire 12-item manifest, public key, Mac+2 release fields+17 docs/internal 389 files, public/internal 261 files')
expected={}
for rel,h in internal.items():
 if not rel.startswith('package/root/'):continue
 k=rel.split('/',2)[2]
 if k.endswith('/overview.js'):
  body=P('src',rel).read_bytes()
  assert body.count(b'@PROXY_GUARD_VERSION@')==1
  h=digest(body.replace(b'@PROXY_GUARD_VERSION@',b'2.0.0 (r10)'))
 expected[k]=h
assert len(expected)==100
print('source expected static and UI hashes:',json.dumps({k:h for k,h in expected.items() if k.startswith('www/')}))
native={'usr/libexec/proxy-guard-core','usr/lib/lua/proxy_guard_native.so','usr/lib/ucode/proxy_guard_observe.so'}
run(apk,'--no-network','--version')
print('apk binary SHA-256',digest((apk.parent/'.apk.bin').read_bytes()))
dest=P('tmp')/sys.argv[1]
dest.mkdir()
for arch in ('x86_64','aarch64_generic','aarch64_cortex-a53','aarch64_cortex-a72','aarch64_cortex-a76'):
 ip=cand/f'luci-app-proxy-guard_2.0.0-10_{arch}.ipk'
 ap=cand/f'luci-app-proxy-guard-2.0.0-r10_{arch}.apk'
 with tarfile.open(ip)as t:
  with tarfile.open(fileobj=io.BytesIO(t.extractfile('./control.tar.gz').read()))as control:
   raw=control.extractfile('./control').read().decode().splitlines()
   assert 'Version: 2.0.0-10' in raw and 'Architecture: '+arch in raw
  with tarfile.open(fileobj=io.BytesIO(t.extractfile('./data.tar.gz').read()))as data:
   assert len([m for m in data if m.isfile()])==103
   ipbytes={m.name.removeprefix('./'):data.extractfile(m).read() for m in data if m.isfile()}
 apath=(dest/('apkfull-'+arch)).absolute();apath.mkdir()
 cmd=(apk,'--no-network','--keys-dir',keys)
 run(*cmd,'verify',ap)
 run(*cmd,'extract','--no-chown','--destination',apath,ap,stdout=subprocess.DEVNULL)
 apbytes={str(f.relative_to(apath)):f.read_bytes()for f in apath.rglob('*')if f.is_file() and not str(f.relative_to(apath)).startswith('lib/apk/packages/')}
 for variant,data in [('ipk',ipbytes),('apk',apbytes)]:
  assert set(data)==set(expected)|native and len(data)==103
  assert all(digest(data[k])==expected[k] for k in expected)
  folder=(dest/(variant+'-'+arch)).absolute();folder.mkdir()
  for k in sorted(native):
   assert data[k].startswith(b'\x7fELF\x02\x01') and int.from_bytes(data[k][18:20],'little')==(62 if arch=='x86_64' else 183)
   (folder/P(k).name).write_bytes(data[k])
   print(variant,arch,k,digest(data[k]))
  print('PASS',variant,arch,'100 non-ELF payload files match r10 source including UI + 3 ELF architecture headers')
 run('python3','-B','src/tools/test_sdk_staging.py','--packages',cand,'--arch',arch,'--native',dest/('ipk-'+arch))
 run('python3','-B','src/tools/test_apk_artifacts.py','--apks',cand,'--ipks',cand,'--arch',arch,'--native',dest/('apk-'+arch),'--apk-tool',apk,'--keys-dir',keys)
print('PASS 5 APK signatures, 10 payloads and 5 recipe pairs. ELF input from same packages, no independent compilation.')
