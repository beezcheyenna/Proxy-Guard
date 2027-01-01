if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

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
with Case(fw,'none','upgrade' if upgrade else 'fresh') as c:
 c.path.rename(Q.parent/'focus/runs'/c.path.name);c.path=Q.parent/'focus/runs'/c.path.name
 c.info['from']='2.1.0-r7';c.info['ipk']=record['sha256']
 stage=c.ram/'kit';stage.mkdir()
 tests=stage/'source/tests';tests.mkdir(parents=True)
 for f in ('client_adapters_test.uc','passwall_runtime_profile_test.uc','passwall_reload_test.uc','passwall_redirect_test.uc','passwall_proof_test.uc','passwall2_verdict_test.uc','passwall_verdict_test.uc','native_modules.sh','native_permit.sh','client_binding_test.lua','feature014_test.lua','resource_metrics_test.lua','native016_test.lua','net_targets_test.lua','nft_inventory_fallback_test.lua','status_permit_reason_test.lua','passwall_runtime_binding_test.lua','passwall_reconcile_test.lua','migration_test.lua','heartbeat_log_test.lua','fast_state_test.uc','heartbeat_fast_test.uc','passwall_log_test.uc','passwall_log_languages.uc','passwall_log_corpus.json','native_ech.py','native_h2.py','native_tls_policy.py','net_loopback.py','udp_retry_order.py','heartbeat_api_test.lua','passwall_rule_wait_test.lua','public_heartbeat_test.lua','core_test.lua'):
  shutil.copy2(source/'tests'/f,tests/f)
 # A cold-case proxy must never reuse a still valid (hostname, port)
 # cache entry. Keep repeated requests within a case on that same port.
 for file,lo,pat in [('native_ech.py',21010,'("127.0.0.1",0)'),('native_h2.py',21210,"('127.0.0.1',0)")]:
  f=tests/file
  txt=f.read_text();assert txt.count(pat)==1
  f.write_text('pg_cold_ports=iter(range(%d,%d))\n'%(lo,lo+180)+txt.replace(pat,pat[:-2]+'next(pg_cold_ports))'))
 shutil.copytree(kitroot/'fixtures',stage/'fixtures')
 shutil.copytree(kitroot/'tlsrunner',stage/'tlsrunner')
 for file in ('gencheck','qa.nft'):shutil.copy2(kitroot/'scratch'/file,stage/file)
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
  prev=P(os.environ['R7'])/'candidate'
  old=next(prev.glob('*.ipk'))
  assert sha(old)=='dd80f7835dc2ce4c542d8c7f9c57359350bf5955b4a43ffb36f403600c521ccf'
  (stage/'old').mkdir();shutil.copy2(old,stage/'old'/old.name)
  data=json.loads((stage/'files.json').read_text())
  data['old']={'files':json.loads((prev/'files.json').read_text())['luci-app-proxy-guard']['files'],'pkg':'2.1.0-7','sha256':sha(old)}
  (stage/'files.json').write_text(json.dumps(data))
 media=''.join(sha(f)+'  '+str(f.relative_to(stage))+'\n' for f in sorted(stage.rglob('*')) if f.is_file())
 (stage/'media.sha256').write_text(media);(c.path/'media.sha256').write_text(media)
 kit=c.tmp/'kit.raw';image(kit,112,stage)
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
 step('protocol','set -e; mkdir -p /tmp/pg-source/package/root/usr; ln -s /usr/lib /tmp/pg-source/package/root/usr/lib; export PG_SOURCE=/tmp/pg-source; for t in core_test public_heartbeat_test heartbeat_api_test passwall_rule_wait_test; do lua source/tests/$t.lua; done')
 step('rule-checks','set -e; mkdir -p /tmp/pg-source/tests; cp source/tests/passwall*test.uc /tmp/pg-source/tests/; cd /tmp/pg-source; for n in reload redirect proof verdict; do ucode tests/passwall_${n}_test.uc; done; ucode tests/passwall2_verdict_test.uc')
 step('ech','set -e; mkdir -p /var/run/proxy-guard; chmod 700 /var/run/proxy-guard; export PG_ECH_FIXTURES=/mnt/pg-test/fixtures; export LUA_PATH="/usr/lib/?.lua;;"; python3 -Bu source/tests/native_ech.py')
 step('h2','set -e; export PG_ECH_FIXTURES=/mnt/pg-test/fixtures; export LUA_PATH="/usr/lib/?.lua;;"; python3 -Bu source/tests/native_h2.py')
 step('tls','PG_TEST_TLS_STAGE_TRACE=1 sh tlsrunner/py source/tests/native_tls_policy.py')
 step('udp-order','python3 -Bu source/tests/udp_retry_order.py')
 step('loopback','set -e; mkdir -p /tmp/pg-source/tests; cp source/tests/net_loopback.py /tmp/pg-source/tests/; LUA=lua sh tlsrunner/py /tmp/pg-source/tests/net_loopback.py')
 step('regression','set -e; cd /tmp/pg-source; ln -s /usr/libexec package/root/usr/libexec; cp -a /mnt/pg-test/source/tests/. tests/; export PG_SOURCE=/tmp/pg-source; export LUA_PATH="/usr/lib/?.lua;;";sh tests/native_modules.sh')
 step('generation','./gencheck')
 step('profiles','set -e; cd /tmp/pg-source; ucode tests/client_adapters_test.uc; ucode tests/passwall_runtime_profile_test.uc')
 step('finish','set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; sha256sum /usr/lib/lua/proxy_guard_native.so')
 c.info['verified']=True
