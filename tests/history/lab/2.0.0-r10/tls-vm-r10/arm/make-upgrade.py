if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
s=Path('runner.py').read_text()
s=s.replace('Offline ARM64 fresh install and life cycle. Never installs the legacy package.', 'Offline ARM64 r8 -> r10, reboot and removal').replace("Q/'arm'/'runs'","Q/'arm'/'upgrades'").replace("self.name='pgTLS-arm-'","self.name='pgTLS-upgrade-'")
s=s.replace("scenario='arm-check'","scenario='arm-upgrade'")
s=s.replace("'-nodefaults','-no-reboot','-nic'","'-nodefaults','-nic'")
s=s.replace("  self.rec['kit']=",'''  assert chip=='g'
  old=Q/'old'; manifest=old/'SHA256SUMS'
  assert sha(manifest)=='f717d034ac2ff3aef591e962ec6727f35b249ba35a01f453c34a469bdc9a7d82'
  oldfiles={name:h for h,name in (l.split()for l in manifest.read_text().splitlines())}
  prior=next(old.glob('*_aarch64_generic.'+typ))
  assert sha(prior)==oldfiles[prior.name] and sha(old/'proxy-guard-local.pem')==oldfiles['proxy-guard-local.pem']
  self.rec['old_sha']=sha(prior)
  (pack/'prior').mkdir()
  shutil.copy2(prior,pack/'prior'/prior.name)
  if v=='25':
   (pack/'prior-keys').mkdir()
   shutil.copy2(old/'proxy-guard-local.pem',pack/'prior-keys/proxy-guard-local.pem')
  with (pack/'sum').open('a')as f:f.write(sha(prior)+'  prior/'+prior.name+'\\n')
  self.rec['kit']=''')
s=s.replace("assert [p for p in self.rec['kit'] if p.endswith('.pem')]==['candidate-keys/proxy-guard-local.pem']", "assert sorted(p for p in self.rec['kit'] if p.endswith('.pem'))==['candidate-keys/proxy-guard-local.pem','prior-keys/proxy-guard-local.pem']")
s=s.replace("add lua liblua5.1.5 ","add curl libcurl4 libnghttp2-14 lua liblua5.1.5 ")
s=s.replace("cd /mnt/pg/deps && opkg install ./liblua*.ipk ./libuci-lua*.ipk ./lua_*.ipk ./luci-lib*.ipk","opkg install /mnt/pg/deps/*.ipk")
q1=s.index("   self.do('apk --no-network --repositories-file /dev/null --keys-dir /mnt/pg/candidate-keys verify")
q2=s.index("  else:",q1)
q3=s.index("   self.do('opkg install /mnt/pg/*.ipk'",q2)
q4=s.index("  self.do(\"set -e; test ! -x /usr/bin/curl",q3)
q5=s.index("  self.do('''lua -e 'local m=require")
n=s[q1:q2];np=s[q3:q4]
s=s[:q1]+n.replace('candidate-keys','prior-keys').replace('pg/*.apk','pg/prior/*.apk').replace('install.log','r8-install.log')+s[q2:q3]+np.replace('pg/*.ipk','pg/prior/*.ipk').replace('install.log','r8-install.log')+'''  before=self.do(('opkg list-installed' if v=='24' else 'apk --no-network list --installed')+" | grep '^luci-app-proxy-guard'",'r8-version.log')
  assert re.search(r'2\\.0\\.0-r?8(\\s|$)',before),before
  self.do("set -e; test $(uci get proxy_guard.main.enabled) = 0; test $(uci get proxy_guard.main.socks_port) = 1070; uci set proxy_guard.main.socks_port=15671; uci set proxy_guard.main.public_hb_timeout=4; uci set proxy_guard.main.log_kib=72; uci commit proxy_guard; test -z \\"$(uci changes proxy_guard)\\"; /etc/init.d/proxy-guard restart; sleep 7; sha256sum /usr/lib/lua/proxy_guard_native.so", "r8-custom.log",180)
  self.do('uci export proxy_guard','r8.uci')
  self.do('sha256sum /etc/config/proxy_guard','r8.sha256')
  oldrpc=json.loads(self.do('ubus -S -t 50 call proxy_guard status', 'r8-rpc.json',80))
  assert oldrpc['enabled']==False and oldrpc['package_release']==8
  if v=='25':
'''+n+'''  else:
'''+np+'''  self.do("set -e; test -s /etc/ssl/certs/ca-certificates.crt; /usr/libexec/proxy-guard-core check; lua -e 'local m=require \\"proxy_guard_native\\"; assert(type(m.https_batch)==\\"function\\"); print(m.version)'", "native.log",120)
  self.do('uci export proxy_guard','upgraded.uci')
  self.do('sha256sum /etc/config/proxy_guard','upgraded.sha256')
  assert (self.path/'r8.uci').read_bytes()==(self.path/'upgraded.uci').read_bytes()
  self.rec['config_preserved']=True
  self.rec['byte_equal']=(self.path/'r8.sha256').read_bytes()==(self.path/'upgraded.sha256').read_bytes()
'''+s[q5:]
b1=s.index("  start=time.monotonic();buf=b''")
b2=s.index("  self.started=True",b1)
boot=s[b1:b2]
s=s.replace("  self.rec['result']='executed'",'''  self.record()
  assert (self.path/'r8.uci').read_bytes()==(self.path/'after.uci').read_bytes()
  self.sock.sendall(b'sync; reboot\\r')
'''+boot+'''  after=self.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; cat /proc/sys/kernel/random/boot_id','reboot-id.txt')
  assert after!=(self.path/'end.log').read_text().strip().splitlines()[-1]
  self.do("set -e; for a in $(seq 1 60); do ubus -t 5 list proxy_guard | grep -qx proxy_guard && break; sleep 2; done; test $(uci get proxy_guard.main.socks_port) = 15671; test $(uci get proxy_guard.main.enabled) = 0; /usr/libexec/proxy-guard-core check", "reboot-check.log",260)
  self.do('uci export proxy_guard','reboot.uci')
  assert (self.path/'r8.uci').read_bytes()==(self.path/'reboot.uci').read_bytes()
  x=json.loads(self.do('ubus -S -t 50 call proxy_guard status', 'reboot-rpc.json',90))
  assert x['enabled']==False and x['package_release']==10 and x['enforcement']=='off' and x['firewall_present']==False
  final=self.do('cd /www/luci-static/resources && sha256sum '+' '.join(expected)+' /usr/libexec/proxy-guard-core /usr/lib/lua/proxy_guard_native.so /usr/lib/ucode/proxy_guard_observe.so','reboot-files.txt')
  assert post==final
  self.rec['reboot']=True;self.record()
  self.do(('opkg remove ' if v=='24' else 'apk --no-network --repositories-file /dev/null del ')+'luci-app-proxy-guard','remove.log',350)
  self.do('set -e; sleep 5; test ! -e /usr/libexec/proxy-guard-core; test ! -e /usr/libexec/rpcd/proxy_guard; test ! -e /etc/init.d/proxy-guard; test ! -e /usr/lib/lua/proxy_guard_native.so; test ! -e /usr/share/luci/menu.d/luci-app-proxy-guard.json; for f in /etc/rc.d/*proxy-guard*; do test ! -L "$f"; done; if ubus -t 5 list proxy_guard|grep -qx proxy_guard; then exit 14; fi; if nft list table inet proxy_guard; then exit 15; fi; ls /etc/config/proxy_guard* 2>/dev/null || :; echo removed','removed.log',90)
  self.rec['removed']=True
  self.rec['result']='executed' ''')
compile(s,'upgrade.py','exec')
Path('upgrade.py').write_text(s)
t=Path('matrix.py').read_text().replace("'runner.py'","'upgrade.py'").replace("('g','a76','a53','a72')","('g',)")
Path('matrix-upgrade.py').write_text(t)
