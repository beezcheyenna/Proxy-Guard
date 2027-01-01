"""Re-run dependency-bound pure repository tests from the lab's cached OpenWrt distribution."""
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

import os,pathlib,tempfile,shutil,subprocess as sp,hashlib,json,tarfile,io
A=pathlib.Path(__file__).resolve().parent
source=pathlib.Path((_lab_root + '/tmp/1.0.2-lab/src'))
pkgs=pathlib.Path((_lab_root + '/cache/proxy-guard/feeds/ow24/pkg'))
f=pathlib.Path((_lab_root + '/vm/proxy-guard/base/ow24.raw'))
results=[]
with tempfile.TemporaryDirectory(dir=A/'tmp') as tmp:
 t=pathlib.Path(tmp)/'src'
 shutil.copytree(source,t)
 b=pathlib.Path(tmp)
 img=b/'fs.img'
 with f.open('rb') as fp,img.open('wb') as out:
  fp.seek(33792*512)
  for i in range(104):out.write(fp.read(1048576))
 def debug(command):return sp.check_output(['debugfs','-R',command,img],stderr=sp.DEVNULL,text=True)
 print(debug('cat /etc/openwrt_release').strip())
 for name,target in [('/lib/libc.so','loader'),('/lib/libgcc_s.so.1','libgcc_s.so.1'),('/usr/lib/libjson-c.so.5.4.0','libjson-c.so.5'),('/www/luci-static/resources/cbi.js','cbi.js')]:
  path=b/target
  debug('dump '+name+' '+str(path))
  print(name,path.stat().st_size,hashlib.sha256(path.read_bytes()).hexdigest())
 (b/'loader').chmod(0o700)
 for key,file in [('lua','lua5.1'),('liblua5.1.5','liblua.so.5.1.5'),('luci-lib-nixio','nixio.so'),('luci-lib-jsonc','jsonc.so')]:
  ipk,=pkgs.glob(key+'_*.ipk')
  print(ipk.name,hashlib.sha256(ipk.read_bytes()).hexdigest())
  with tarfile.open(ipk) as pkg:
   with tarfile.open(fileobj=io.BytesIO(pkg.extractfile('./data.tar.gz').read())) as data:
    if key=='luci-lib-nixio':
     for lua in ['fs.lua','util.lua']:
      target=b/'nixio'/lua
      target.parent.mkdir(exist_ok=True)
      target.write_bytes(data.extractfile('./usr/lib/lua/nixio/'+lua).read())
    item,=[m for m in data if m.isfile() and m.name.endswith('/'+file)]
    target=b/('luci/'+file if key=='luci-lib-jsonc' else file)
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(data.extractfile(item).read())
    print([r.strip() for r in sp.check_output(['readelf','-d',target],text=True).splitlines() if 'NEEDED' in r])
 env=dict(os.environ,PG_SOURCE=str(t),TMPDIR=tmp,HOME=tmp,TEMP=tmp,TMP=tmp,PG_LUCI_CBI=str(b/'cbi.js'),LUA_PATH=tmp+'/?.lua;;',LUA_CPATH=tmp+'/?.so')
 for name in ['passwall_runtime_binding_test.lua','passwall_rule_wait_test.lua','client_binding_test.lua','public_heartbeat_test.lua','i18n_test.js']:
  path='tests/'+name
  cmd=[b/'loader','--library-path',b,b/'lua5.1'] if name.endswith('.lua') else ['node']
  assert (t/path).read_bytes()==(source/path).read_bytes()
  r=sp.run(cmd+[path],cwd=t,env=env,timeout=30,capture_output=True,text=True)
  results.append(dict(path=path,sha256=hashlib.sha256((source/path).read_bytes()).hexdigest(),rc=r.returncode,stdout=r.stdout.replace(tmp,'WORK'),stderr=r.stderr.replace(tmp,'WORK')))
  print(path,r.returncode,r.stdout.strip()[-180:],r.stderr[:250])
(A/'baseline-firmware.json').write_text(json.dumps(results,ensure_ascii=False,indent=1)+'\n')
