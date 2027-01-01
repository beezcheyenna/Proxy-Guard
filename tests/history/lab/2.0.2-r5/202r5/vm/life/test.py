if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runtime import *
import tarfile
fw='is24'
oldver=sys.argv[1]
checks={'2.0.2-4':'f2a13fe6b0c1980012c301d00f46f4761d014863c622a21237f3f4b700a97e98','2.0.0-8':'d26fe4008c279f92a38269ea925e875451c47b84419c79e596a0e931a20e51b1','2.0.1-2':'2cfb1ebfbc517fe91b438f3ae7247f391c56fb5236bd9a81cbdaea7557c7e041'}
os.environ.update(GROUP7=VER+'-upgrade-'+oldver,CAP7='2')
kitroot=Q.parent
source=kitroot/'src'
record={'filename':'luci-app-proxy-guard_2.0.2-5_x86_64.ipk','sha256':'180074dcea738147290bab48d5720cc3b40bdbe8d9cbdaa30a8dc3ca9a880600','module_sha256':'648e2fb36b08142ef0c1fe0b66860458d8116600692c2f9c6c642120f2ec6b15'}
with Case(fw,'none','upgrade-'+oldver) as c:
 stage=c.tmp/'kit';stage.mkdir()
 (stage/'old').mkdir()
 prior=Q.parent/'old'/('luci-app-proxy-guard_'+oldver+'_x86_64.ipk')
 assert sha(prior)==checks[oldver]
 shutil.copy2(prior,stage/'old'/prior.name)
 (stage/'oldver').write_text(oldver)
 tests=stage/'source/tests';tests.mkdir(parents=True)
 for f in ('native_tls_policy.py','net_loopback.py','heartbeat_api_test.lua','passwall_rule_wait_test.lua','public_heartbeat_test.lua','core_test.lua'):
  shutil.copy2(source/'tests'/f,tests/f)
 if fw=='is24':
  pkg=Q.parent/'ipk'/record['filename']
  assert sha(pkg)==record['sha256']
  (stage/'new').mkdir()
  shutil.copy2(pkg,stage/'new'/pkg.name)
  shutil.copy2(SRC/'guest.py',stage/'guest.py')
  with tarfile.open(pkg) as f:
   with tarfile.open(fileobj=f.extractfile('./data.tar.gz')) as t:
    files={x.name.removeprefix('./'):hashlib.sha256(t.extractfile(x).read()).hexdigest() for x in t if x.isfile()}
  (stage/'files.json').write_text(json.dumps({'new':{'files':files,'pkg':VER.replace('-r','-'),'sha256':sha(pkg)}}))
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
 step('luci','set -e; f=$(find /www -name cbi.js | head -n1); echo "$f"; if test -f "$f";then cp "$f" /mnt/pg-evidence/cbi.js;fi')
 step('install','python3 -Bu guest.py')
 step('module','echo "'+record['module_sha256']+'  /usr/lib/lua/proxy_guard_native.so" | sha256sum -c -')
 step('protocol','set -e; mkdir -p /tmp/pg-source/package/root/usr; ln -s /usr/lib /tmp/pg-source/package/root/usr/lib; export PG_SOURCE=/tmp/pg-source; for t in core_test public_heartbeat_test heartbeat_api_test passwall_rule_wait_test; do lua source/tests/$t.lua; done')
 step('tls',('PG_TEST_TLS_COMPAT_ONLY=1 ' if fw=='is24' else '')+'PG_TEST_TLS_STAGE_TRACE=1 python3 -Bu source/tests/native_tls_policy.py')
 if fw=='ow25':
  step('loopback','set -e; mkdir -p /tmp/pg-source/tests; cp source/tests/net_loopback.py /tmp/pg-source/tests/; LUA=lua python3 -Bu /tmp/pg-source/tests/net_loopback.py')
 step('finish','set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; sha256sum /usr/lib/lua/proxy_guard_native.so')
 c.info['verified']=True
