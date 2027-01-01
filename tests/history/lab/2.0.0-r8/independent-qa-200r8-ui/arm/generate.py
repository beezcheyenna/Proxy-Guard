if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import ast
assert P.cwd().name=='arm'
def rep(s,a,b):
 assert a in s,a
 return s.replace(a,b)
s=P('original/runner7.py').read_text()
for a,b in [("Q/'runs'","Q/'arm'/'runs'"),("'qa7-'","'qa8-'"),("variant='r7'","variant='r8'"),("2.0.0-7","2.0.0-8"),("checks/r7.json","checks/r8.json"),("script='scripts/arm64'","script='arm'"),("fdedf70c53787e75cdbe5f1bede3fed0d1a8404b44a5828557b51ec3bf546521","3a914d11e39014d21b255a8e81ffc795aed5743a7e8ced2789c5ccec64990a52"),("'a76':'max'","'a76':'cortex-a76'"),("r?7(?:","r?8(?:"),("'package_release')==7","'package_release')==8"),("['feeds','repositories','keys']","['feeds','repositories']")]:
 s=rep(s,a,b)
s=rep(s,"self.tmp=Q/'staging'/name;self.tmp.mkdir()","self.tmp=Q/'staging'/('arm8-'+name.split('-')[-1]);self.tmp.mkdir();assert len(str(self.tmp/'ser').encode())<108")
s=rep(s,"  self.case=self","  self.rec['slot']=self.tmp.name;self.case=self")
s=rep(s,"  image(w/'input.raw',32,pack)",'''  self.rec['kit']={str(f.relative_to(pack)):sha(f) for f in pack.rglob('*') if f.is_file()}
  assert not any('guard' in p for p in self.rec['kit'] if p.startswith(('deps/','feeds/')))
  if v=='25':
   assert (pack/'repositories').read_text().splitlines()==[f'/mnt/pg/feeds/{i}/packages.adb' for i in range(4)]
   assert [p for p in self.rec['kit'] if p.endswith('.pem')]==['candidate-keys/proxy-guard-local.pem']
  self.rec.update(base_before=sha(self.disk),kernel_file=str(k),engine=sha(SRC/'engine.py'),guard=sha(SRC/'vmguard.py'))
  image(w/'input.raw',32,pack)''')
s=rep(s,"  if v=='25':\n   self.do('apk","""  self.do('set -e; ip link show; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; test ! -e /usr/libexec/proxy-guard; cat /proc/sys/kernel/random/boot_id', 'isolation.log')
  if v=='25':
   pub=self.do('sha256sum /mnt/pg/candidate-keys/proxy-guard-local.pem','public-key.log')
   assert pub.split()[0]==self.rec['kit']['candidate-keys/proxy-guard-local.pem']
   self.do('apk""")
s=rep(s,"  s=json.loads(self.do('ubus -t 50",'''  expected={'proxy_guard_i18n.js':'763214c9b3ec761924b4435af6347c4487b141890de4e4226c566da9ced3ccad','proxy_guard_setup.js':'f4df6508d88617e0d1387a83c9863f83e9bd3e000fe7c84c96321ff7294e912c','view/proxy-guard/overview.js':'c5e6fede8c3dad67556cd7d749532e77d6a40d28390b8e33d28a6efe59f1317a','view/proxy-guard/raw.js':'90c1300086d9bb167215d41e99d44c7561f1bed26497cebd286cb4a0c1eed75a'}
  raw=self.do('cd /www/luci-static/resources && sha256sum '+' '.join(expected),'resources.txt')
  actual={p:h for h,p in (line.split() for line in raw.splitlines())}
  assert actual==expected
  self.rec['resources']=actual
  self.do('set -e; cd /www/luci-static/resources; grep -F "2.0.0 (r8)" view/proxy-guard/overview.js; sha256sum /usr/libexec/proxy-guard-core /usr/lib/lua/proxy_guard_native.so /usr/lib/ucode/proxy_guard_observe.so','version.txt')
  service='ubus -S -t 35 call service list \\'{"name":"proxy-guard"}\\''
  self.do(service,'before-services.json')
  self.do('uci export proxy_guard','before.uci')
  s=json.loads(self.do('ubus -t 50''')
s=rep(s,"  for port in ('0','1','65535','65536'):","""  self.do(service,'after-services.json')
  self.rec['preflight']={}
  for port in ('0','1','65535','65536'):""")
s=rep(s,"   assert answer.get('ok')","   self.rec['preflight'][port]=answer.get('ok')\n   assert answer.get('ok')")
s=rep(s,"  self.rec['result']='executed'",'''  self.do('uci export proxy_guard','after.uci')
  assert (self.path/'before.uci').read_bytes()==(self.path/'after.uci').read_bytes()
  self.do('set -e; test "$(uci get proxy_guard.main.enabled)" = 0; test -z "$(uci changes proxy_guard)"; nft list tables; ip link show; cat /proc/sys/kernel/random/boot_id','end.log')
  self.rec['result']='executed' ''')
s=rep(s,"  a.stop();a.rec['finished']",'''  a.stop()
  if a.rec.get('exit')!=0:a.rec['result']='incomplete'
  a.rec['base_after']=sha(a.disk)
  a.rec['finished']''')
s=rep(s,"  if a.proc and a.proc.poll()!=None:shutil.rmtree(a.tmp)","  if a.rec['result']=='executed' and a.proc and a.proc.poll()!=None and a.tmp.resolve().parent==Q/'staging' and a.tmp.name.startswith('arm8-'):shutil.rmtree(a.tmp)")
ast.parse(s);P('runner.py').write_text(s)
v=P('original/vmguard8.py').read_text().replace('qemu-system-x86_64','qemu-system-aarch64')
v=v[:v.index(" devs=")]+''' assert args.count('-nic')==1 and '-netdev' not in args and '-net' not in args
 assert not any('net-pci' in a or a.startswith(('tap,','user,','bridge,','vde,','vhost-user,')) for a in args)
 assert all(args[i+1].startswith(('virtio-blk-pci,','virtio-rng-pci,')) for i,a in enumerate(args) if a=='-device')
 assert int(os.environ['CAP7'])==8
 # Avoid holding the group's launch lock while waiting. Leave a slot for UI.
 while True:
  ids=vmstate()
  if len(ids)<7 and os.getloadavg()[0]<24 and int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])>10*2**20:
   with (Q/'logs/start.lock').open('a')as lock:
    try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:pass
    else:
     current=vmstate()
     if len(current)<7 and sum(comm.startswith('qemu-system-aar') for _,comm in current)<4:
      name=args[args.index('-name')+1]
      note('before',current,name=name)
      p=sp.Popen(args,**kw)
      actual=note('boot',pid=p.pid,name=name)
      if actual['count']>8:
       p.terminate();p.wait();note('excess-abort',pid=p.pid);raise RuntimeError('concurrency violation')
      return p
  time.sleep(2)
'''
ast.parse(v);P('vmguard.py').write_text(v)
