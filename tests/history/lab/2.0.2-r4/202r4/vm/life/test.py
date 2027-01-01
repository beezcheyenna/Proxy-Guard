if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runtime import *
import tarfile
fw=sys.argv[1]
assert fw in ('ow24','ow25')
os.environ.update(GROUP7=VER+'-tls-'+fw,CAP7='4')
kitroot=Q.parent/'baseline' if VER=='2.0.2-r3' else Q.parent
source=kitroot/'src'
build=kitroot/'out'/(fw[2:]+'-x86_64')
record=json.loads((build/'result.json').read_text())
with Case(fw,'none','negotiate') as c:
 stage=c.tmp/'kit';stage.mkdir()
 tests=stage/'source/tests';tests.mkdir(parents=True)
 for f in ('native_tls_policy.py','net_loopback.py','heartbeat_api_test.lua','passwall_rule_wait_test.lua','public_heartbeat_test.lua','core_test.lua'):
  shutil.copy2(source/'tests'/f,tests/f)
 if fw=='ow24':
  pkg=build/record['filename']
  assert sha(pkg)==record['sha256']
  (stage/'new').mkdir()
  shutil.copy2(pkg,stage/'new'/pkg.name)
  shutil.copy2(SRC/'guest.py',stage/'guest.py')
  with tarfile.open(pkg) as f:
   with tarfile.open(fileobj=f.extractfile('./data.tar.gz')) as t:
    files={x.name.removeprefix('./'):hashlib.sha256(t.extractfile(x).read()).hexdigest() for x in t if x.isfile()}
  (stage/'files.json').write_text(json.dumps({'new':{'files':files,'pkg':VER.replace('-r','-'),'sha256':sha(pkg)}}))
 else:
  kit=kitroot/'kit'
  pkg=next(kit.glob('*.apk'))
  sigs={n:h for h,n in map(str.split,(kit/'SHA256SUMS').read_text().splitlines())}
  assert all(sha(kit/f)==h for f,h in sigs.items())
  files=json.loads((kit/'files.json').read_text())['luci-app-proxy-guard']['files']
  assert files['usr/lib/lua/proxy_guard_native.so']==record['module_sha256']
  (stage/'new').mkdir()
  for f in (pkg,kit/'proxy-guard-local.pem'):
   shutil.copy2(f,stage/'new'/f.name)
  shutil.copy2(SRC/'guest.py',stage/'guest.py')
  (stage/'files.json').write_text(json.dumps({'new':{'files':files,'pkg':VER,'sha256':sha(pkg)}}))
 media=''.join(sha(f)+'  '+str(f.relative_to(stage))+'\n' for f in sorted(stage.rglob('*')) if f.is_file())
 (stage/'media.sha256').write_text(media);(c.path/'media.sha256').write_text(media)
 kit=c.tmp/'kit.raw';image(kit,32,stage)
 g=Machine(c,fw,base(fw),[kit]);g.boot()
 g.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; mkdir -p /mnt/pg-test /mnt/pg-evidence; mount -o ro /dev/vdb /mnt/pg-test; mount /dev/vdc /mnt/pg-evidence; cd /mnt/pg-test; sha256sum -c media.sha256 >/tmp/verified; cat /etc/openwrt_release; test ! -e /usr/lib/lua/proxy_guard_native.so; test ! -e /usr/lib/proxy-guard; python3 -Bu -c "import ssl; print(ssl.OPENSSL_VERSION)"','clean.txt')
 def step(name,cmd):
  dest='/mnt/pg-evidence/'+name+'.log'
  r,s=g.command('cd /mnt/pg-test && ( '+cmd+' ) >'+dest+' 2>&1; x=$?; tail -n 5 '+dest+'; exit $x',195)
  (g.path/(name+'.txt')).write_text(s+'\n')
  c.info.setdefault('tests',{})[name]=r;c.record();log(fw,name,r,s[-480:])
  if r: raise RuntimeError(name+' failed')
 step('install','python3 -Bu guest.py')
 step('module','echo "'+record['module_sha256']+'  /usr/lib/lua/proxy_guard_native.so" | sha256sum -c -')
 step('protocol','set -e; mkdir -p /tmp/pg-source/package/root/usr; ln -s /usr/lib /tmp/pg-source/package/root/usr/lib; export PG_SOURCE=/tmp/pg-source; for t in core_test public_heartbeat_test heartbeat_api_test passwall_rule_wait_test; do lua source/tests/$t.lua; done')
 step('tls',('PG_TEST_TLS_COMPAT_ONLY=1 ' if fw=='ow24' else '')+'PG_TEST_TLS_STAGE_TRACE=1 python3 -Bu source/tests/native_tls_policy.py')
 if fw=='ow25':
  step('loopback','set -e; mkdir -p /tmp/pg-source/tests; cp source/tests/net_loopback.py /tmp/pg-source/tests/; LUA=lua python3 -Bu /tmp/pg-source/tests/net_loopback.py')
 step('finish','set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; sha256sum /usr/lib/lua/proxy_guard_native.so')
 c.info['verified']=True
