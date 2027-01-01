if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)

from runtime import *
import tarfile
fw=sys.argv[1]
assert fw in ('ow24','is24')
upgrade='upgrade' in sys.argv[2:]
os.environ.update(GROUP7=VER+'-tls-'+fw,CAP7='8')
kitroot=Q.parent
source=kitroot/'src'
build=kitroot/'candidate'
record=json.loads((build/'result.json').read_text())
with Case(fw,'none','cache-port-control') as c:
 stage=c.ram/'kit';stage.mkdir()
 tests=stage/'source/tests';tests.mkdir(parents=True)
 for f in ('native_permit.sh','status_permit_reason_test.lua','nft_inventory_fallback_test.lua','client_binding_test.lua','net_targets_test.lua','observation_test.lua','resource_metrics_test.lua','passwall_runtime_binding_test.lua','native_ech.py','native_tls_policy.py','net_loopback.py','heartbeat_api_test.lua','passwall_rule_wait_test.lua','public_heartbeat_test.lua','core_test.lua'):
  shutil.copy2(source/'tests'/f,tests/f)
 shutil.copytree(P((_lab_root + '/projects/2.0.2-r18'))/'integration/fixtures',stage/'fixtures')
 shutil.copy2(P((_lab_root + '/projects/2.0.2-r18'))/'integration/test.py',tests/'integration.py')
 # Separate the authenticated scenarios while preserving the cache within each scenario.
 auth=tests/'integration.py'
 probe=auth.read_text()
 bind='s.bind(("127.0.0.1",0))'
 assert probe.count(bind)==1
 probe=probe.replace('with tempfile.TemporaryDirectory() as tmp:', 'fresh_ports=iter([22410,22411,22412,22413,22413,22414,22415,22416])\nwith tempfile.TemporaryDirectory() as tmp:')
 probe=probe.replace(bind, 's.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("127.0.0.1",next(fresh_ports)))')
 probe=probe.replace('port=s.getsockname()[1]','port=s.getsockname()[1];print("SOCKS port",case,port,flush=True)')
 # A fresh listener at the *same* cache key should inherit the negative entry.
 empty='    run("empty",[dns,plain,plain],"unavailable",again=2)'
 assert probe.count(empty)==1
 probe=probe.replace(empty, '    run("empty",[plain,plain],"unavailable",again=2)\n'+empty)
 auth.write_text(probe)
 compile(probe,str(auth),'exec')
 (tests/'sanity.sh').write_text('set -e; mkdir -p /tmp/pg-source/package/root/usr; ln -s /usr/lib /tmp/pg-source/package/root/usr/lib; export PG_SOURCE=/tmp/pg-source; for t in status_permit_reason_test nft_inventory_fallback_test client_binding_test net_targets_test observation_test resource_metrics_test passwall_runtime_binding_test; do echo "$t"; lua source/tests/$t.lua; done\n')
 pkg=build/record['filename']
 assert sha(pkg)==record['sha256']
 (stage/'new').mkdir()
 shutil.copy2(pkg,stage/'new'/pkg.name)
 shutil.copy2(SRC/'guest.py',stage/'guest.py')
 with tarfile.open(pkg) as f:
  with tarfile.open(fileobj=f.extractfile('./data.tar.gz')) as t:
   files={x.name.removeprefix('./'):hashlib.sha256(t.extractfile(x).read()).hexdigest() for x in t if x.isfile()}
 (stage/'files.json').write_text(json.dumps({'new':{'files':files,'pkg':VER.replace('-r','-'),'sha256':sha(pkg)}}))
 if upgrade:
  prev=Q/'prev'
  old=next(prev.glob('*.ipk'))
  assert sha(old)=='cf24e79bba0e5136f3d240340a9e17a37f042eb5ceafcc12ef1bfc8a56e986ec'
  (stage/'old').mkdir();shutil.copy2(old,stage/'old'/old.name)
  data=json.loads((stage/'files.json').read_text())
  data['old']={'files':json.loads((prev/'files.json').read_text())['luci-app-proxy-guard']['files'],'pkg':'2.0.2-23','sha256':sha(old)}
  (stage/'files.json').write_text(json.dumps(data))
 media=''.join(sha(f)+'  '+str(f.relative_to(stage))+'\n' for f in sorted(stage.rglob('*')) if f.is_file())
 (stage/'media.sha256').write_text(media);(c.path/'media.sha256').write_text(media)
 kit=c.tmp/'kit.raw';image(kit,48,stage)
 g=Machine(c,fw,base(fw),[kit]);g.boot()
 g.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; mkdir -p /mnt/pg-test /mnt/pg-evidence; mount -o ro /dev/vdb /mnt/pg-test; mount /dev/vdc /mnt/pg-evidence; cd /mnt/pg-test; sha256sum -c media.sha256 >/tmp/verified; cat /etc/openwrt_release; date -u; test ! -e /usr/lib/lua/proxy_guard_native.so; test ! -e /usr/lib/proxy-guard; python3 -Bu -c "import ssl; print(ssl.OPENSSL_VERSION)"','clean.txt')
 def step(name,cmd):
  dest='/mnt/pg-evidence/'+name+'.log'
  r,s=g.command('cd /mnt/pg-test && ( '+cmd+' ) >'+dest+' 2>&1; x=$?; tail -n 5 '+dest+'; exit $x',195)
  (g.path/(name+'.txt')).write_text(s+'\n')
  c.info.setdefault('tests',{})[name]=r;c.record();log(fw,name,r,s[-480:])
  if r: raise RuntimeError(name+' failed')
 step('install','python3 -Bu guest.py')
 step('module','echo "'+record['module_sha256']+'  /usr/lib/lua/proxy_guard_native.so" | sha256sum -c -')
 step('authenticated','set -e; mkdir -p /var/run/proxy-guard; chmod 700 /var/run/proxy-guard; export PG_ECH_FIXTURES=/mnt/pg-test/fixtures; export LUA_PATH="/usr/lib/?.lua;;"; python3 -Bu source/tests/integration.py')
 step('permit','set -e; sh source/tests/native_permit.sh; if nft list table inet proxy_guard >/dev/null 2>&1; then exit 1; fi')
 step('status','sh source/tests/sanity.sh')
 step('finish','set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; sha256sum /usr/lib/lua/proxy_guard_native.so')
 c.info['verified']=True
