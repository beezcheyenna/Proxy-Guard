"""Check all ARM r10 files in offline packages, then pin the three ELF and four JS references."""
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
import io,json,hashlib,os,sys,re,subprocess as sp,tarfile,tempfile,shutil
assert __debug__ and P.cwd()==P((_lab_root + '/projects/2.0.1-2.0.2/arm')) and os.getuid()!=0
Q=P.cwd().parent
c=Q/'candidate'
h=lambda b:hashlib.sha256(b).hexdigest()
digest=lambda p:h(p.read_bytes())
sha=sys.argv[1]
meta=json.loads((Q/'checks/r2.json').read_text())
assert digest(c/'SHA256SUMS')==sha==meta['sha']
checks={p:k for k,p in (l.split() for l in (c/'SHA256SUMS').read_text().splitlines())}
assert checks==meta['items'] and all(digest(c/p)==k for p,k in checks.items())
root=Q/'src/package/root'
assert re.search(r'(?m)^M.PACKAGE_RELEASE\s*=\s*2$',(root/'usr/lib/proxy-guard/core.lua').read_text())
expected={str(p.relative_to(root)):h(p.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.1 (r2)')) for p in root.rglob('*')if p.is_file()}
ui='www/luci-static/resources/'
ref={'UI':{k[len(ui):]:s for k,s in expected.items() if k.startswith(ui) and k.endswith('.js')}}
assert len(ref['UI'])==4
assert re.search(r"(?m)^PKG_RELEASE:=2$",(root.parent/"Makefile").read_text())
native={'usr/libexec/proxy-guard-core','usr/lib/lua/proxy_guard_native.so','usr/lib/ucode/proxy_guard_observe.so'}
apk=P((_lab_root + '/tmp/lab-base/builds/25-x86-64/staging_dir/host/bin/apk'))
def command(*args):sp.run(tuple(str(i) for i in args),check=True)
command(apk,'--no-network','--version')
print('Pinned manifest',sha,'static files per package',len(expected),'apk',digest(apk.parent/'.apk.bin'))
with tempfile.TemporaryDirectory(dir=P.cwd(),prefix='reference-')as name:
 tmp=P(name);keys=tmp/'keys';keys.mkdir()
 shutil.copy2(c/'proxy-guard-local.pem',keys/'proxy-guard-local.pem')
 for chip in ('generic','cortex-a53','cortex-a72','cortex-a76','x86_64'):
  arch='aarch64_'+chip if chip!='x86_64' else chip
  ip=c/f'luci-app-proxy-guard_2.0.1-2_{arch}.ipk'
  ap=c/f'luci-app-proxy-guard-2.0.1-r2_{arch}.apk'
  for file in [ip,ap]:assert digest(file)==checks[file.name]
  with tarfile.open(ip)as t:
   with tarfile.open(fileobj=io.BytesIO(t.extractfile('./control.tar.gz').read()))as control:
    info=control.extractfile('./control').read().decode().splitlines()
    assert 'Version: 2.0.1-2' in info and 'Architecture: '+arch in info
   with tarfile.open(fileobj=io.BytesIO(t.extractfile('./data.tar.gz').read()))as data:
    ipbytes={m.name.removeprefix('./'):data.extractfile(m).read() for m in data if m.isfile()}
  apath=tmp/arch;apath.mkdir()
  cmd=(apk,'--no-network','--keys-dir',keys)
  command(*cmd,'verify',ap)
  command(*cmd,'extract','--no-chown','--destination',apath,ap)
  apbytes={str(f.relative_to(apath)):f.read_bytes()for f in apath.rglob('*')if f.is_file() and not str(f.relative_to(apath)).startswith('lib/apk/packages/')}
  for fmt,data in [('ipk',ipbytes),('apk',apbytes)]:
   assert set(data)==set(expected)|native
   assert all(h(data[k])==expected[k] for k in expected)
   assert all(data[k].startswith(b'\x7fELF\x02\x01') and int.from_bytes(data[k][18:20],'little')==(183 if arch!="x86_64" else 62) for k in native)
   ref[fmt+'-'+arch]={k:h(data[k])for k in sorted(native)}
   if arch=='x86_64':(Q/'life'/(fmt+'.json')).write_text(json.dumps({'luci-app-proxy-guard':dict(arch=arch,version='2.0.1-2',files={k:h(b) for k,b in data.items()})}))
   print('PASS' ,fmt,arch,len(data))
with P('reference.json').open('w')as f:json.dump(ref,f,indent=2,sort_keys=True)
