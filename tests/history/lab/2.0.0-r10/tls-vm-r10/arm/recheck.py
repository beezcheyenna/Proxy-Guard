if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from engine import *
class Recheck(Machine):
 def record(self):
  save(self.path/'recheck.json',self.rec)
 def go(self,d,r):
  args=r['command'][:];w=self.tmp
  assert r['reboot'] and r['config_preserved'] and r['base_before']==r['base_after']==sha(P(r['base']))
  assert r['error']=='timeout on serial'
  assert not P('/proc',str(r['pid'])).exists()
  assert any(json.loads(l)[0]=='remove.log' and json.loads(l)[3]==0 for l in (d/'steps.jsonl').read_text().splitlines())
  assert str(w.resolve()).startswith(str(Q/'staging/arm10-')) and (w/'vm.qcow2').is_file()
  self.rec.update(overlay_before=sha(w/'vm.qcow2'),prior_pid=r['pid'],prior_slot=r['slot'],runner=sha(P(__file__)))
  args[args.index('-name')+1]='pgTLS-removed-'+d.name+'-'+secrets.token_hex(3)
  args[args.index('-chardev')+1]='socket,id=c,path=ser2,server=on,wait=off,logfile='+str(self.path/'console.log')
  args.insert(args.index('-nic'),'-no-reboot')
  with (self.path/'qemu.log').open('wb')as f:self.proc=vmguard.launch(args,cwd=w,stdin=sp.DEVNULL,stdout=f,stderr=f,start_new_session=True)
  self.rec.update(pid=self.proc.pid,command=args);self.record()
  self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(8)
  for _ in range(150):
   try:self.sock.connect(str(w/'ser2'));break
   except (ConnectionRefusedError,FileNotFoundError):
    if self.proc.poll()!=None:raise RuntimeError('startup failed')
    time.sleep(.1)
  start=time.monotonic();buf=b'';key=0
  while time.monotonic()-start<280:
   buf=(buf+self.read(.8))[-14000:]
   if time.monotonic()-key<3:continue
   if b'activate this console'in buf or b'init complete'in buf or time.monotonic()-start>80:
    self.sock.sendall(b'\r');key=time.monotonic()
    if b':~#'in buf or b'root@'in buf:
     try:
      if not self.command('test -b /dev/vdb && ubus -t 4 list system | grep -qx system && dmesg -n 1',12)[0]:break
     except TimeoutError:continue
  else:raise TimeoutError('recheck boot')
  self.started=True;self.rec['ready']=time.time();self.record()
  boot=self.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; cat /proc/sys/kernel/random/boot_id','cold-id.txt')
  assert boot!=(d/'reboot-id.txt').read_text().strip()
  self.do('set -e; test ! -e /usr/libexec/proxy-guard-core; test ! -e /usr/libexec/rpcd/proxy_guard; test ! -e /etc/init.d/proxy-guard; test ! -e /usr/lib/lua/proxy_guard_native.so; test ! -e /usr/share/luci/menu.d/luci-app-proxy-guard.json; for f in /etc/rc.d/*proxy-guard*; do test ! -L "$f"; done; echo clean','files.log')
  inventory=self.do('opkg list-installed' if r['version']=='24' else 'apk --no-network list --installed','packages.log')
  assert 'luci-app-proxy-guard' not in inventory and 'luci-base' in inventory
  self.do('set -e; for i in $(seq 1 40); do ubus -t 5 list uci | grep -qx uci && break; sleep 2; done; ubus -t 5 list | grep -x uci; if ubus -t 5 list|grep -qx proxy_guard; then exit 14; fi; if nft list table inet proxy_guard 2>/dev/null; then exit 15; fi; ls /etc/config/proxy_guard* 2>/dev/null || :; echo removed','removed.log',170)
  self.rec['removed']=True
def once(v):
 d=next(P('upgrades').glob('arm'+v+'-g-*/arm'+v))
 while True:
  if (d/'arm.json').exists():
   rec=json.loads((d/'arm.json').read_text())
   if 'finished' in rec:break
  time.sleep(.8)
 if rec.get('removed'):return
 a=Recheck()
 a.tmp=Q/'staging'/rec['slot'];a.case=a;a.path=d.resolve()/'recheck';a.path.mkdir()
 a.proc=None;a.sock=None;a.started=False;a.export=a.tmp/'unused';a.rec=dict(started=time.time())
 try:a.go(d,rec)
 finally:
  a.stop()
  a.rec.update(finished=time.time(),base_after=sha(P(rec['base'])))
  a.record()
 assert a.rec['removed'] and a.rec['exit']==0 and a.rec['base_after']==rec['base_before']
 assert a.tmp.resolve().parent==Q/'staging' and a.tmp.name.startswith('arm10-')
 shutil.rmtree(a.tmp)
 print('POST-REMOVE COLD BOOT PASS',v,flush=True)
once(sys.argv[1])
