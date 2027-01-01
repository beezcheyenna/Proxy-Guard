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
import hashlib,json,os,re,subprocess as sp,sys
W,R=map(P,(os.environ['W'],os.environ['R']))
sys.path.insert(0,str(W/'src/tools'))
import build_ipk as ip
def run(*args):return sp.check_output(args,text=True)
def sha(data):return hashlib.sha256(data).hexdigest()
target=sys.argv[1]
series,arch=target.split('-',1)
assert ip.VERSION=='2.1.0-8' and arch in ip.ARCHES and series in ('24','25')
sdk=W/('sdk-'+target)
st=next((sdk/'build_dir').glob('target-*/luci-app-proxy-guard-2.1.0'))
payload=st/'.pkgdir/luci-app-proxy-guard'
tool=next((sdk/'staging_dir').glob('toolchain-*/bin/*musl-strip'))
os.environ['STAGING_DIR']=str(next((sdk/'staging_dir').glob('target-*')))
dest=R/'builds'/target
native=dest/'native'
native.mkdir(parents=True,exist_ok=True)
for k in ip.BINARIES:
 f=native/P(k).name
 assert (payload/k).read_bytes()==(st/f.name).read_bytes()
 sp.run([tool,'--strip-unneeded','-o',f,payload/k],check=True)
 data=f.read_bytes()
 assert all(x not in data for x in [_lab_os.fsencode(_lab_root + '/'),b'Users/',str(W).encode()])
 assert int.from_bytes(data[18:20],'little')=={'x86_64':62}.get(arch,183)
 dyn=run('readelf','-d',f)
 assert not re.search(r'RPATH|RUNPATH',dyn)
 if f.name=='proxy_guard_native.so':
  assert 'BIND_NOW' in dyn and 'GNU_RELRO' in run('readelf','-Wl',f)
  assert set(re.findall(r'Shared library: \[(.*?)\]',dyn))=={'libc.so','libgcc_s.so.1','libjson-c.so.5','liblua.so.5.1.5'}
  syms=run('readelf','--dyn-syms','-W',f)
  assert len([l for l in syms.splitlines() if ' GLOBAL ' in l and ' UND ' not in l])==24
  (dest/'native-abi.log').write_text(dyn+syms)
spec=type('Args',(),dict(native=native,arch=arch))()
files={k.removeprefix('./'):(sha(b),m)for k,b,m in ip.package_files(ip.SPECS[0][2],spec)}
assert set(files)=={str(p.relative_to(payload))for p in payload.rglob('*') if p.is_file()}
for k,(h,m) in files.items():
 f=payload/k
 assert f.stat().st_mode&0o777==m,k
 if k not in ip.BINARIES:
  assert sha(f.read_bytes())==h,k
  assert not any(i in f.read_bytes()for i in [b'BEGIN RSA PRIVATE KEY',b'BEGIN PRIVATE KEY',b'Users/',_lab_os.fsencode(_lab_root + '/')]),k
assert len(files)==106
print('SDK target check OK:',target,len(files),flush=True)
if series=='25':
 apk=sdk/'staging_dir/host/bin/apk'
 sp.run(['python3','-B','src/tools/build_apk.py','--output',dest,'--arch',arch,'--native',native,'--apk-tool',apk,'--keys-dir',W/'pub','--sign-key',W/'private/qa.pem'],check=True)
 f=next(dest.glob('*.apk'))
 meta=json.loads(run(apk,'adbdump','--format','json',f))
 info=meta['info']
 assert info['version']=='2.1.0-r8' and info['arch']==arch and info['name']=='luci-app-proxy-guard'
 assert len(meta['scripts'])==6
 actual={}
 for d in meta['paths']:
  for item in d.get('files',[]):
   k='/'.join(x for x in [d.get('name',''),item['name']]if x)
   if k.startswith('lib/apk/packages/'):continue
   assert k not in actual
   actual[k]=item['hash'],item['acl']['mode']
 assert actual==files
 (dest/'apk-meta.json').write_text(json.dumps(meta,indent=1)+'\n')
 for keys in ['empty','release-pub']:
  bad=sp.run([apk,'--no-network','--keys-dir',W/keys,'verify',f],text=True,capture_output=True)
  assert bad.returncode!=0 and 'UNTRUSTED' in (bad.stdout+bad.stderr).upper(),(bad.returncode,bad.stdout,bad.stderr)
  print(keys,'negative validation ok')
else:
 sp.run(['python3','-B','src/tools/build_ipk.py','--output',dest,'--arch',arch,'--native',native],check=True)
 f=next(dest.glob('*.ipk'))
 sp.run(['python3','-B','src/tools/test_sdk_staging.py','--packages',dest,'--arch',arch,'--native',native],check=True)
(dest/'artifact.json').write_text(json.dumps(dict(filename=f.name,arch=arch,size=f.stat().st_size,sha256=sha(f.read_bytes()),product_files=len(files)),indent=2)+'\n')
print((dest/'artifact.json').read_text())
