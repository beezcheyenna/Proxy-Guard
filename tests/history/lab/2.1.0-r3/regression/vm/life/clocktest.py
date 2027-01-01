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
 c.path.rename(Q.parent/'h2time/runs'/c.path.name);c.path=Q.parent/'h2time/runs'/c.path.name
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
 f=tests/'native_h2.py'
 txt=f.read_text()
 txt=txt[:txt.index("    yes=['0'")]+"""    for repeat in range(16):
        slow=run('slow-peer',urls=(weburl,ipurl),limit=1050)
        assert slow[0]==['0','204','fallback','-'] and slow[1][:3]==['28','0','attempted']
"""
 txt=txt.replace("  for _,r in ipairs(net.https(c,urls)) do",r"""  local function now()
    local fd=io.open('/proc/uptime','r')
    local ret=fd:read('*n')
    fd:close()
    return ret
  end
  local t=now()
  local batch=net.https(c,urls)
  io.stderr:write('batch ', tostring(now()-t),' ms ',tostring(batch[1].milliseconds),' ',tostring(batch[2].milliseconds), '\n')
  for _,r in ipairs(batch) do""")
 txt=txt.replace("if case in ('slow-peer','dns-stall'): assert elapsed<limit/1000+.32,(case,elapsed)","print('TIMED', case, round(elapsed,5), result.stderr.strip(), 'OK' if elapsed<limit/1000+.32 else 'LATE',flush=True)")
 txt=txt.replace("                    start=time.monotonic()", """                    gaps=[]
                    done=threading.Event()
                    def beat():
                        prev=time.monotonic()
                        while not done.wait(.005):
                            now=time.monotonic();gaps.append(now-prev);prev=now
                    hb=threading.Thread(target=beat,daemon=True);hb.start()
                    start=time.monotonic()""").replace("                    elapsed=time.monotonic()-start","""                    elapsed=time.monotonic()-start
                    done.set();hb.join()
                    print('BEAT max_gap_s',round(max(gaps,default=0),6),flush=True)""")
 f.write_text(txt)
 shutil.copytree(kitroot/'fixtures' ,stage/'fixtures')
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
  prev=Q/'prev'
  old=next(prev.glob('*.ipk'))
  assert sha(old)=='d4a0ee4f706b9a168220cfdb132f87c22aa2b760ec84695a085299f589a20fb9'
  (stage/'old').mkdir();shutil.copy2(old,stage/'old'/old.name)
  data=json.loads((stage/'files.json').read_text())
  data['old']={'files':json.loads((prev/'files.json').read_text())['luci-app-proxy-guard']['files'],'pkg':'2.1.0-1','sha256':sha(old)}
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
 step('h2','set -e; export PG_ECH_FIXTURES=/mnt/pg-test/fixtures; export LUA_PATH="/usr/lib/?.lua;;"; python3 -Bu source/tests/native_h2.py')
 step('timing-limit',"test $(grep -c 'TIMED.* OK' /mnt/pg-evidence/h2.log) -eq 16")
 step('finish','set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; sha256sum /usr/lib/lua/proxy_guard_native.so')
 c.info['verified']=True
