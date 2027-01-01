"""Offline ARM64 fresh install and life cycle. Never installs the legacy package."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from engine import *
class Arm(Machine):
 def __init__(self,ver,chip):
  assert ver in ('24','25') and chip in ('g','a53','a72','a76')
  self.ver=ver;self.fw='arm'+ver;self.chip=chip
  name=self.fw+'-'+chip+'-'+secrets.token_hex(4)
  self.name='qa7-'+name;self.path=Q/'runs'/name/self.fw;self.path.mkdir(parents=True)
  self.tmp=Q/'staging'/name;self.tmp.mkdir()
  self.proc=None;self.sock=None;self.started=False;self.export=self.tmp/'unused'
  self.disk=LAB/'vm/base'/('arm'+ver+'.raw')
  self.rec={'base':str(self.disk),'chip':chip,'started':time.time(),'version':ver,'result':'in-progress'}
  self.case=self
 def record(self):
  save(self.path/'arm.json',self.rec)
  case=dict(variant='r7',fw=self.fw,client='none',scenario='arm-check',args=[self.chip],script='scripts/arm64',runner=sha(P(__file__)),code=os.environ['GROUP7'],profile='2.0.0-7',started=self.rec['started'],result=self.rec['result']if 'finished'in self.rec else 'in-progress')
  case[self.fw]=self.rec
  if 'finished'in self.rec:case['finished']=self.rec['finished']
  save(self.path.parent/'case.json',case)
 def do_arm(self):
  w=self.tmp;v=self.ver;chip=self.chip
  typ='ipk'if v=='24'else'apk'
  assert self.disk.is_file() and not self.disk.stat().st_mode&0o222
  k=next((LAB/'cache').glob('openwrt-'+v+'.*-armsr-armv8-generic-kernel.bin'))
  package=next(CAND.glob('*_aarch64_'+('generic'if chip=='g'else 'cortex-'+chip)+'.'+typ))
  target=json.loads((Q/'checks/r7.json').read_text())['items'][package.name]
  assert sha(package)==target
  assert sha(CAND/'SHA256SUMS')=='fdedf70c53787e75cdbe5f1bede3fed0d1a8404b44a5828557b51ec3bf546521'
  src=LAB/'build/arm-liveC14'/(v+'-'+chip)
  pack=w/'pack';pack.mkdir()
  for f in (['feeds','repositories','keys']if v=='25' else ['deps']):
   if (src/f).is_dir():shutil.copytree(src/f,pack/f)
   else:shutil.copy2(src/f,pack/f)
  if v=='25':
   assert sha(CAND/'proxy-guard-local.pem')==json.loads((Q/'checks/r7.json').read_text())['items']['proxy-guard-local.pem']
   (pack/'candidate-keys').mkdir()
   shutil.copy2(CAND/'proxy-guard-local.pem',pack/'candidate-keys/proxy-guard-local.pem')
  shutil.copy2(package,pack/package.name)
  (pack/'sum').write_text(target+'  '+package.name+'\n')
  image(w/'input.raw',32,pack)
  call('qemu-img','create','-q','-f','qcow2','-F','raw','-b',self.disk,w/'vm.qcow2')
  args=['qemu-system-aarch64','-name',self.name,'-machine','virt,gic-version=3,accel=tcg','-cpu',{'g':'cortex-a53','a53':'cortex-a53','a72':'cortex-a72','a76':'max'}[chip],'-smp','2','-m','1024','-kernel',str(k),'-append','root=/dev/vda rootwait rootfstype=ext4 rw console=ttyAMA0 net.ifnames=0 panic=0','-nodefaults','-no-reboot','-nic','none','-monitor','none','-display','none','-chardev','socket,id=c,path=ser,server=on,wait=off,logfile='+str(self.path/'console.log'),'-serial','chardev:c','-drive','file=vm.qcow2,if=none,id=d,format=qcow2','-device','virtio-blk-pci,drive=d,addr=0x4','-drive','file=input.raw,if=none,id=m,readonly=on,format=raw','-device','virtio-blk-pci,drive=m,addr=0x5','-object','rng-random,id=rng,filename=/dev/urandom','-device','virtio-rng-pci,rng=rng,addr=0x7']
  with (self.path/'qemu.log').open('wb')as f:self.proc=vmguard.launch(args,cwd=w,stdin=sp.DEVNULL,stdout=f,stderr=f,start_new_session=True)
  self.rec.update(pid=self.proc.pid,command=args,package=package.name,sha256=target,kernel=sha(k));self.record()
  self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(8)
  for _ in range(150):
   try:self.sock.connect(str(w/'ser'));break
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
  else:raise TimeoutError('arm boot')
  self.started=True;self.rec['ready']=time.time();self.record()
  self.do('set -e; uname -a; cat /etc/openwrt_release; test "$(uname -m)" = aarch64; test ! -e /sys/class/net/eth0; test ! -f /etc/config/proxy_guard; mkdir -p /mnt/pg; mount -o ro /dev/vdb /mnt/pg; cd /mnt/pg; sha256sum -c sum; df -h /','identity.log')
  if v=='25':
   self.do('apk --no-network --no-cache --repositories-file /mnt/pg/repositories add curl libcurl4 libnghttp2-14 lua liblua5.1.5 libuci-lua luci-lib-jsonc luci-lib-nixio','dependencies.log',310)
   if chip!='g':self.do("printf '%s\\n' aarch64_generic aarch64_cortex-"+chip+" >/etc/apk/arch")
   self.do('apk --no-network --repositories-file /dev/null --keys-dir /mnt/pg/candidate-keys verify /mnt/pg/*.apk && apk --no-network --repositories-file /dev/null --keys-dir /mnt/pg/candidate-keys add /mnt/pg/*.apk','install.log',330)
  else:
   self.do('opkg install /mnt/pg/deps/*.ipk','dependencies.log',360)
   if chip!='g':self.do("opkg print-architecture | tee /tmp/qa-arches; cat /tmp/qa-arches >> /etc/opkg.conf; echo 'arch aarch64_cortex-"+chip+" 30' >>/etc/opkg.conf; opkg print-architecture","arches.log")
   self.do('opkg install /mnt/pg/*.ipk','install.log',320)
  self.do('set -e; test -x /usr/libexec/proxy-guard; test "$(uci get proxy_guard.main.enabled)" = 0; /etc/init.d/rpcd restart; sleep 6; ubus -t 35 list proxy_guard; uci export proxy_guard','defaults.txt',100)
  installed=self.do("set -e; "+("opkg list-installed"if v=='24'else"apk --no-network list --installed")+" | grep '^luci-app-proxy-guard';cd /mnt/pg;sha256sum luci-app-proxy-guard*","verify.txt",100)
  assert target in installed and re.search(r'2\.0\.0-r?7(?:\s|$)',installed)
  self.rec['installed_line']=installed.splitlines()[0]
  s=json.loads(self.do('ubus -t 50 call proxy_guard status','state.json',75))
  self.rec['state']={k:s.get(k)for k in ('mode','phase','version','enabled','enforcement','firewall_present','package_release')}
  assert s.get('package_release')==7 and s['version']=='2.0.0' and s['enabled']==False and s['enforcement']=='off'
  self.do('set -e; /etc/init.d/proxy-guard restart; sleep 6; ubus -t 50 call proxy_guard status; nft list tables; df -h /','restart.txt',130)
  now=json.loads(self.do('ubus -S -t 50 call proxy_guard status','restarted.json',80))
  assert now.get('package_release')==7 and now.get('enabled')==False and now.get('enforcement')=='off'
  for port in ('0','1','65535','65536'):
   draft={'mode':'monitor','enabled':'1','interfaces':['br-lan'],'sources4':['192.0.2.0/24'],'sources6':['fd77:88::/64'],'socks_port':port,'targets':['https://one.test/|204','https://two.test/|204']}
   data=json.dumps({'draft':json.dumps(draft,separators=(',',':'))},separators=(',',':'))
   answer=json.loads(self.do("ubus -S -t 46 call proxy_guard preflight '"+data+"'","check-"+port+".json",85))
   assert answer.get('ok')==(port in ('1','65535')),answer.get('error')
  self.rec['result']='executed'
def run(ver,chip):
 assert shutil.disk_usage(Q).free>12*2**30
 a=Arm(ver,chip);log(a.name,'begin')
 try:a.do_arm()
 except Exception as e:
  a.rec['error']=str(e)[:270];a.rec['result']='incomplete';traceback.print_exc()
 finally:
  a.stop();a.rec['finished']=time.time();a.record();log(a.name,a.rec['result'])
  if a.proc and a.proc.poll()!=None:shutil.rmtree(a.tmp)
 return a.rec['result']
if __name__=='__main__':
 assert sys.argv[3]=='arm-check'
 raise SystemExit(0 if run(sys.argv[1][3:],sys.argv[4])=='executed' else 3)
