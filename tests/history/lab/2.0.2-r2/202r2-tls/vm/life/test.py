if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runtime import *
import tarfile
fw=sys.argv[1]
assert fw in ('ow24','ow25')
os.environ.update(GROUP7='r2-tls-'+fw,CAP7='6')
kitroot=Q.parent
source=kitroot/'src'
build=kitroot/'out'/(fw[2:]+'-x86_64')
record=json.loads((build/'result.json').read_text())
with Case(fw,'none','negotiate') as c:
 stage=c.tmp/'kit';stage.mkdir()
 tests=stage/'source/tests';tests.mkdir(parents=True)
 for f in ('native_tls_policy.py','net_loopback.py','heartbeat_api_test.lua','public_heartbeat_test.lua','core_test.lua'):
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
  (stage/'files.json').write_text(json.dumps({'new':{'files':files,'pkg':'2.0.2-2','sha256':sha(pkg)}}))
 else:
  path=build/'native/proxy_guard_native.so'
  assert sha(path)==record['module_sha256']
  shutil.copy2(path,stage/path.name)
  shutil.copytree(source/'package/root/usr/lib/proxy-guard',stage/'proxy-guard')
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
 if fw=='ow24':
  step('install','python3 -Bu guest.py')
 else:
  step('stage','set -e; cp -R proxy-guard /usr/lib/; cp proxy_guard_native.so /usr/lib/lua/; mkdir -p /var/run/proxy-guard; chmod 700 /var/run/proxy-guard; lua -e "assert(require(\'proxy_guard_native\').version==\'2.0.2\')"')
 step('module','echo "'+record['module_sha256']+'  /usr/lib/lua/proxy_guard_native.so" | sha256sum -c -')
 step('protocol','set -e; mkdir -p /tmp/pgr2/package/root/usr; ln -s /usr/lib /tmp/pgr2/package/root/usr/lib; export PG_SOURCE=/tmp/pgr2; for t in core_test public_heartbeat_test heartbeat_api_test; do lua source/tests/$t.lua; done')
 step('tls',('PG_TEST_TLS_COMPAT_ONLY=1 ' if fw=='ow24' else '')+'PG_TEST_TLS_STAGE_TRACE=1 python3 -Bu source/tests/native_tls_policy.py')
 if fw=='ow25':
  step('loopback','LUA=lua python3 -Bu source/tests/net_loopback.py')
 step('finish','set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; sha256sum /usr/lib/lua/proxy_guard_native.so')
 c.info['verified']=True
