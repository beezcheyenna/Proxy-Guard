if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runtime import *
fw=sys.argv[1]
assert fw in ('is24','ow24')
mode=sys.argv[2] if len(sys.argv)>2 else 'pair'
assert mode in ('pair','touch','current')
os.environ.update(GROUP7='pg210-ui-'+fw,CAP7='8')
repo=Q.parent.parent
pkg=next((repo/'candidate').glob('*.ipk'))
old=next((repo/'vm/prev').glob('*.ipk'))
assert sha(old)=='cf24e79bba0e5136f3d240340a9e17a37f042eb5ceafcc12ef1bfc8a56e986ec'
assert sha(pkg)==(pkg.parent/'SHA256SUMS').read_text().split()[0]
with Case(fw,'none',mode) as c:
 c.info.update(r23=sha(old),candidate=sha(pkg));c.record()
 stage=c.tmp/'kit';stage.mkdir()
 for f in [old,pkg]:shutil.copy2(f,stage/f.name)
 (stage/'sha256sums').write_text(''.join(sha(f)+'  '+f.name+'\n' for f in (old,pkg)))
 kit=c.tmp/'kit.raw';image(kit,16,stage)
 g=Machine(c,fw,base(fw),[kit],True)
 g.boot()
 log('guest ready',fw)
 isolation='test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"'
 g.do('set -e; '+isolation+'; mkdir -p /mnt/qa /mnt/out; mount -o ro /dev/vdb /mnt/qa; mount /dev/vdc /mnt/out; cd /mnt/qa; sha256sum -c sha256sums; cat /etc/openwrt_release; test ! -e /usr/lib/proxy-guard','clean.txt')
 def install(f,rev):
  info=g.do('set -e; '+isolation+'; opkg install /mnt/qa/'+f.name+'; opkg status luci-app-proxy-guard | grep -F "Version: '+('2.1.0-' if rev=='1' else '2.0.2-')+rev+'"; uci -q get luci.main.mediaurlbase; /etc/init.d/rpcd restart; sha256sum /www/luci-static/resources/view/proxy-guard/overview.js /usr/lib/lua/proxy_guard_native.so /etc/config/proxy_guard','install-'+rev+'.txt',135)
  digest=json.loads((f.parent/'files.json').read_text())['luci-app-proxy-guard']['files']
  for file in ('www/luci-static/resources/view/proxy-guard/overview.js','usr/lib/lua/proxy_guard_native.so','etc/config/proxy_guard'):
   assert digest[file] in info,file
  assert 'Not found' not in info
  log(fw,'installed',rev)
  return info.splitlines()[-1]
 before=install(old,'23') if mode in ('pair','current') else install(pkg,'1')
 g.do('set -e; uci set network.lan.proto=static; uci set network.lan.ipaddr=10.77.0.1; uci set network.lan.netmask=255.255.255.0; uci commit network; uci set luci.main.lang=auto; uci commit luci; /etc/init.d/network reload; /etc/init.d/uhttpd restart; cat /proc/uptime','ui-net.txt')
 for _ in range(230):
  if (Q.parent/'scripts/ready').exists():break
  time.sleep(1)
 else: raise RuntimeError('QA scripts not ready')
 disk=c.tmp/'disk';media=disk/'ui';media.mkdir(parents=True)
 for name in ['start.sh','check.cjs','touch.cjs','live.cjs']:
  shutil.copy2(Q.parent/'scripts'/name,media/name)
 init=(media/'start.sh').read_text().split('exec /mnt/pg-browser/')[0]
 (media/'env.sh').write_text(init+'env | grep -E "^(LD_LIBRARY_PATH|FONTCONFIG_FILE)=" >/tmp/pg-env\n')
 (disk/'sha256sums').write_text(''.join(sha(f)+'  ui/'+f.name+'\n' for f in media.iterdir()))
 shots=c.tmp/'shots.raw';image(shots,16,disk)
 b=Machine(c,'browser',BROWSER/'ubuntu-browser.qcow2',[BROWSER/'browser.raw',BROWSER/'browser-runtime.raw',shots],True)
 b.boot()
 b.do('set -e; mkdir -p /mnt/qa /mnt/out; mount -o ro /dev/vdd /mnt/qa; mount /dev/vde /mnt/out; cd /mnt/qa; sha256sum -c sha256sums','mounted.txt')
 b.do('sh /mnt/qa/ui/env.sh','env.txt',90)
 log('browser ready',fw)
 fails=[]
 def capture(job,rev,driver):
  log(fw,job,'begin')
  cmd='set -a; . /tmp/pg-env; set +a; mkdir -p /mnt/out/'+job+'; cd /mnt/out/'+job+'; /mnt/pg-browser/node/bin/node /mnt/qa/ui/'+driver+'.cjs '+job+' '+fw+' '+rev+' >browser.log 2>&1; r=$?; tail -c 470 browser.log; sync; exit $r'
  rc,out=b.command(cmd,480)
  (b.path/(job+'-tail.txt')).write_text(out+'\n')
  log(fw,job,rc,out[-135:])
  c.info.setdefault('steps',{})[job]=rc;c.record()
  if rc:fails.append(job)
  after=g.do('set -e; '+isolation+'; sha256sum /etc/config/proxy_guard',job+'-after.txt')
  if driver=='check':assert before==after.splitlines()[-1]
 if mode=='pair':
  capture('baseline','23','check')
 if mode in ('pair','current'):
  assert install(pkg,'1')==before
  g.do('set -e; /etc/init.d/uhttpd restart; sleep 2; '+isolation,'upgrade-check.txt')
 if mode!='touch':capture('candidate','1','check')
 capture('touch','1','touch')
 capture('live','1','live')
 g.do('set -e; '+isolation+'; test "$(uci -q get proxy_guard.main.enabled)" = 1; test "$(uci -q get proxy_guard.main.mode)" = monitor; echo "monitor confirmed"; sha256sum /usr/lib/lua/proxy_guard_native.so','final.txt')
 b.do('set -e; '+isolation+'; echo isolated','final.txt')
 assert not fails,fails
 c.info['verified']=True
