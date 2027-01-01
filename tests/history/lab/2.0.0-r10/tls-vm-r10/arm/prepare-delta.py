if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
s=P('target_upgrade.py').read_text().replace('r8 -> r10, reboot and removal','r8 -> r10, side-by-side verification of installed files and configuration.')
s=s.replace("'-nodefaults','-nic'","'-nodefaults','-no-reboot','-nic'")
s=s.replace('/etc/init.d/proxy-guard restart; sleep 7; sha256sum /usr/lib/lua/proxy_guard_native.so','sha256sum /usr/lib/lua/proxy_guard_native.so')
s=s.replace("  oldrpc=json.loads(", """  self.do('set -e; for n in $(seq 1 15); do ubus -t 3 list proxy_guard | grep -qx proxy_guard && exit 0; sleep 1; done; exit 33','r8-ready.log',90)
  oldrpc=json.loads(""")
s=s.replace('/etc/init.d/rpcd restart; sleep 6; ubus -t 35 list proxy_guard;', 'for n in $(seq 1 20); do ubus -t 3 list proxy_guard | grep -qx proxy_guard && break; sleep 1; done; ubus -t 5 list proxy_guard | grep -x proxy_guard;')
s=s[:s.index("  self.do('set -e; /etc/init.d/proxy-guard restart")] + s[s.index("  self.rec['preflight']={}"):s.index("  self.sock.sendall(b'sync; reboot")] + s[s.index("  self.rec['result']='executed'"):]
s=s.replace("  self.rec['result']='executed'","""  assert (self.path/'upgraded.uci').read_bytes()==(self.path/'after.uci').read_bytes()
  assert native['usr/lib/lua/proxy_guard_native.so'] not in (self.path/'r8-custom.log').read_text()
  self.rec['result']='executed'""")
compile(s,'delta.py','exec')
P('delta.py').write_text(s)
m=P('matrix-target.py').read_text().replace('target_upgrade.py','delta.py')
m=m.replace("assert work and", "assert (P('../READY').is_file() and P('reference.json').is_file())\nassert work and")
P('matrix-delta.py').write_text(m)
