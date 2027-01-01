"""QA host runner. No bridges, forwards, external NICs or shared writable bases."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

import os,sys,time,shutil,json,re,subprocess as sp,hashlib,struct,socket,secrets,select,threading,traceback,contextlib,fcntl,signal
from pathlib import Path as P
os.umask(0o077)
SRC=P(__file__).resolve().parent
Q=next(d for d in (SRC,*SRC.parents) if d.name=='2.0.1-2.0.2')
ROOT=P((_lab_root))
assert Q==ROOT/'projects/2.0.1-2.0.2' and Q.stat().st_dev==ROOT.stat().st_dev
LEG=ROOT/'tmp/lab-base'
LAB=LEG/'extended'
VM=ROOT/'vm/proxy-guard'
BROWSER=VM/'browser'
import vmguard
VER='r2'
CAND=Q/'candidate'
FW='is24 ow24 im24 is25 ow25 im25'.split()
CLIENTS='pwxr pwsr p2x p2s hpr ocr nkr'.split()
def save(p,d):
 t=p.with_suffix('.new');t.write_text(json.dumps(d,indent=1,ensure_ascii=False)+'\n');t.replace(p)
def sha(p):
 with p.open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()
def log(*a):print(time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),*a,flush=True)
def call(*args,**kw):return sp.run([str(x)for x in args],check=True,**kw)
def image(p,mb,folder=None):
 with p.open('xb') as f:f.truncate(mb*1024**2)
 call('mkfs.ext4','-Fq','-m','0',*(['-d',folder] if folder else []),p)
def base(fw):
 if fw in ['ow25','is25']:return Q/'prepared'/(fw+'-deps.qcow2')
 return ((LAB/'vm/v14' if fw in ('im24','is25') else VM)/'prepared'/(fw+'-deps.qcow2'))
def chain(p):
 seen=[]
 while True:
  p=p.resolve(strict=True)
  assert p.is_relative_to(ROOT) and p not in seen and p.is_file() and not (p.stat().st_mode&0o222),p
  seen.append(p)
  if p.suffix=='.raw':return seen
  assert p.suffix=='.qcow2'
  with p.open('rb')as f:
   b=f.read(20);assert b[:4]==b'QFI\xfb'
   off,n=struct.unpack('>QI',b[8:])
   if not off:return seen
   assert 0<n<4096
   f.seek(off);p=p.parent/os.fsdecode(f.read(n))
def getslot():
 while True:
  if shutil.disk_usage(Q).free<10*2**30:raise RuntimeError('insufficient disk headroom')
  if int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])>11*2**20:
   for i in range(10,-1,-1):
    h=(Q/'staging'/('slot'+str(i))).open('a')
    try:fcntl.flock(h,fcntl.LOCK_EX|fcntl.LOCK_NB);return h
    except BlockingIOError:h.close()
  time.sleep(2)
class Machine:
 def __init__(self,case,fw,disk,drives,peer=False):
  self.case=case;self.fw=fw;self.web=fw=='browser';self.peer=peer
  self.path=case.path/fw;self.path.mkdir()
  self.tmp=case.tmp/fw;self.tmp.mkdir()
  self.drives=drives;self.disk=disk;self.proc=None;self.sock=None;self.started=False
  self.export=self.tmp/'out.raw'
  self.rec={'base_chain':[str(x)for x in chain(disk)],'mounts':list(map(str,drives)),'boot':False}
  case.info[fw]=self.rec;case.vms.append(self)
 def boot(self):
  w=self.tmp;log('boot',self.case.path.name,self.fw)
  image(self.export,432 if self.web else 96)
  call('qemu-img','create','-q','-f','qcow2','-F','qcow2','-b',self.disk,w/'session.qcow2')
  if self.web:call('qemu-img','resize','-q',w/'session.qcow2','12G')
  sockfile=str(self.case.tmp/'link')
  mac='02:00:5e:02:00:65' if self.web else '02:00:5e:01:01:01'
  mode='off' if self.web or self.fw=='peer' else 'on'
  if self.fw=='peer':mac='02:00:5e:01:01:11'
  args=['qemu-system-x86_64','-name','qa201-'+self.case.path.name+'-'+self.fw,'-nodefaults','-no-reboot','-machine','pc,accel=kvm,smm=off','-cpu','host','-smp','3','-m','2950' if self.web else '2050','-display','none','-nic','none','-netdev','stream,id=only,server='+mode+',addr.type=unix,addr.path='+sockfile,'-device','virtio-net-pci,netdev=only,mac='+mac+',romfile=','-monitor','none','-chardev','socket,id=con,path=ser,server=on,wait=off,logfile='+str(self.path/'console.log'),'-serial','chardev:con','-drive','file=session.qcow2,format=qcow2,if=virtio']
  if self.case.scene=='bootpair':
   if self.fw!='peer':args.remove('-no-reboot')
   args+=['-netdev','stream,id=wan,server='+mode+',addr.type=unix,addr.path='+str(self.case.tmp/'transport'),'-device','virtio-net-pci,netdev=wan,mac='+('02:00:5e:01:02:11' if self.fw=='peer'else'02:00:5e:01:02:01')+',romfile=']
  for disk in self.drives:
   assert disk.resolve().is_relative_to(ROOT) and disk.is_file()
   args+=['-drive','if=virtio,format=raw,readonly=on,file='+str(disk)]
  args+=['-drive','if=virtio,format=raw,file='+str(self.export)]
  with (self.path/'qemu.log').open('wb')as out:self.proc=vmguard.launch(args,stdin=sp.DEVNULL,stdout=out,stderr=sp.STDOUT,cwd=w,start_new_session=True)
  self.rec.update(pid=self.proc.pid,command=args,started=time.time());self.case.record()
  def connect(path):
   ch=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
   for _ in range(200):
    if self.proc.poll()!=None:raise RuntimeError((self.path/'qemu.log').read_text()[-250:])
    try:ch.connect(str(path));ch.settimeout(5);return ch
    except (ConnectionRefusedError,FileNotFoundError):time.sleep(.08)
   raise TimeoutError(str(path))
  self.sock=connect(w/'ser')
  if not self.peer and not self.web:
   empty=connect(sockfile)
   def consume():
    with empty:
     try:
      empty.settimeout(None)
      while empty.recv(65536):pass
     except OSError:pass
   threading.Thread(target=consume,daemon=True).start()
  self.wait_ready()
 def wait_ready(self):
  start=time.monotonic();last=0;b=b'';grub=False
  while time.monotonic()-start<150:
   b=(b+self.read(.55))[-32000:]
   now=time.monotonic()
   if self.started and b'Linux version' not in b and b'activate this console' not in b and now-start<35:continue
   if not grub and b'GRUB' in b and b'Linux version' not in b and now-start>1:
    self.sock.sendall(b'\r');grub=True
   if now-last<2:continue
   if b'activate this console' in b or b'init complete' in b or now-start>23 or b':~#' in b:
    self.sock.sendall(b'\r');last=now
    if b'root@' not in b and b':~#' not in b:continue
    self.sock.sendall(b'\x03\r');time.sleep(.2)
    try:
     check='test -b /dev/vde' if self.web else 'test -e /etc/pgvm-fixture && test -f /.proxy-guard-test-root && ubus -t 3 list session | grep -qx session && dmesg -n 1'
     rc,s=self.command('test "$(id -u)" = 0 && '+check,8)
     if not rc:
      self.rec['boot']=True; self.rec['boot_time']=time.monotonic()-start;self.case.record();self.started=True
      return
    except TimeoutError:pass
  raise TimeoutError('guest not ready')
 def read(self,secs):
  if not select.select([self.sock],[],[],secs)[0]:return b''
  b=self.sock.recv(65536)
  if not b:raise EOFError('console')
  return b
 def command(self,cmd,timeout=85):
  assert len(cmd.encode())<750 and '\n' not in cmd
  k=secrets.token_hex(7)
  message="printf '\\n%s%s\\n' A "+k+"; ( "+cmd+" ); printf '\\n%s%s:%s\\n' Z "+k+" $?\r"
  self.sock.sendall(message.encode())
  end=time.monotonic()+timeout;buf=b''
  while time.monotonic()<end:
   buf+=self.read(.55)
   m=re.search(b'Z'+k.encode()+br':([0-9]+)\r*\n',buf)
   if m:
    output=buf[:m.start()].split(b'A'+k.encode())[-1].decode('utf8','replace').replace('\r','').strip()
    return int(m[1]),output
  raise TimeoutError('timeout on serial')
 def do(self,cmd,name='',timeout=85):
  t=time.time();rc,s=self.command(cmd,timeout)
  if name:(self.path/name).write_text(s+'\n')
  with (self.path/'steps.jsonl').open('a')as f:print(json.dumps([name,t,time.time(),rc]),file=f)
  if rc:raise RuntimeError((name,rc,s[-340:]))
  return s
 def stop(self):
  if not self.proc:return
  if self.proc.poll() is None:
   if self.started:
    try:
     self.command('sync',10);self.sock.sendall(b'poweroff\r');deadline=time.monotonic()+70
     while self.proc.poll()==None and time.monotonic()<deadline:
      try:self.read(.4)
      except (EOFError,ConnectionError):break
     self.proc.wait(timeout=12)
    except Exception as exc:self.rec['stop_note']=str(exc)[:100]
   if self.proc.poll() is None:
    self.proc.terminate()
    try:self.proc.wait(timeout=12)
    except sp.TimeoutExpired:self.proc.kill();self.proc.wait()
  if self.sock:self.sock.close()
  vmguard.note('exited',pid=self.proc.pid,rc=self.proc.returncode)
  self.rec.update(exit=self.proc.returncode,stopped=time.time())
  if self.export.exists():
   dest=self.path/'evidence';dest.mkdir()
   with (self.path/'export.log').open('wb')as out:call('debugfs','-R','rdump / '+str(dest),self.export,stdout=out,stderr=out)
   self.rec['extracted']=sum(1 for p in dest.iterdir() if p.is_file())
  self.case.record()

class Case:
 def __init__(self,fw,client,scene,*args):
  assert fw in FW and client in CLIENTS+['none'] and all(re.fullmatch('[a-zA-Z0-9_.-]+',x)for x in (scene,*args))
  self.fw=fw;self.client=client;self.scene=scene;self.args=args
  self.vms=[];self.slot=None
  token=secrets.token_hex(4)
  self.path=Q/'runs'/('-'.join([time.strftime('%m%d-%H%M%S',time.gmtime()),fw,client,scene,token]))
  self.tmp=Q/'staging'/token
  self.info={'code':os.environ['GROUP7'],'variant':VER,'script':str(SRC.relative_to(Q)),'fw':fw,'client':client,'scenario':scene,'args':args,'started':time.time(),'result':'in-progress'}
 def record(self):save(self.path/'case.json',self.info)
 def __enter__(self):
  self.slot=getslot()
  self.path.mkdir();self.tmp.mkdir()
  self.record()
  return self
 def __exit__(self,typ,val,tb):
  if val:
   (self.path/'runner-error.txt').write_text(''.join(traceback.format_exception(typ,val,tb)))
   self.info['error']=str(val)[:360]
  for vm in reversed(self.vms):
   try:vm.stop()
   except Exception as err:self.info['stop_error']=str(err)
  self.info['finished']=time.time()
  if typ or self.info.get('stop_error') or any(not v.started or v.rec.get('exit')!=0 for v in self.vms):
   self.info['result']='incomplete'
  elif self.info['result']=='in-progress':self.info['result']='executed'
  self.record();log(self.path.name,self.info['result'])
  if all(not v.proc or v.proc.poll()!=None for v in self.vms) and self.tmp.resolve().parent==Q/'staging':
   if self.info.get('stop_error'):log('retain for extraction',self.tmp)
   else:shutil.rmtree(self.tmp)
  self.slot.close()
 def launch(self,peer=False):
  fw=self.fw
  typ='ipk' if fw.endswith('24')else 'apk'
  deps=(LAB/'newlab' if fw in ['im24','is25'] else ROOT/'projects/proxy-guard-lab')/'feeds'/('deps-'+fw+'.raw')
  if fw in ['ow25','is25']:deps=Q/'lab/feeds'/('deps-'+fw+'.raw')
  disk=base(fw)
  mods=(Q if fw in ['ow25','is25']else LAB)/'media'/('mods-'+fw+'.raw')
  work=self.tmp/'kit';work.mkdir()
  for name in ['guest','ui']:shutil.copytree(SRC/name,work/name)
  assert not {'release','repaired'}.intersection(self.args)
  package=next(CAND.glob('luci-app-proxy-guard*x86_64.'+typ))
  self.info['profile']='2.0.1-'+VER[1:]
  (work/'version').write_text(VER[1:]+'\n')
  for p in (package,CAND/'proxy-guard-local.pem'):
   shutil.copy2(p,work/p.name)
  (work/'opts').write_text(' '.join(self.args)+'\n')
  self.info['kit']={str(p.relative_to(work)):sha(p) for p in work.rglob('*') if p.is_file()};self.info['runner']=sha(P(__file__))
  self.info['source_media']={'deps':sha(disk),'client':str(Q/'media'/('clients-'+typ+'.raw'))}
  manifest=json.loads((Q/'checks'/(VER+'.json')).read_text());expected=manifest['items']
  target=expected[package.name]
  assert sha(CAND/'SHA256SUMS')==manifest['sha']==(Q/'checks/locked.sha256').read_text().strip()
  assert self.info['kit']['proxy-guard-local.pem']==expected['proxy-guard-local.pem']
  assert target==self.info['kit'][package.name]
  (work/'sha256sums').write_text(''.join(f'{v}  {n}\n'for n,v in self.info['kit'].items()))
  kit=self.tmp/'kit.raw';image(kit,16,work)
  machine=Machine(self,fw,disk,[kit,deps,Q/'media'/('clients-'+typ+'.raw'),Q/'media/peer.raw',mods],peer)
  self.info['disks']={str(p):sha(p) for p in machine.drives}
  machine.boot()
  machine.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; cat /etc/openwrt_release; uname -r; df -h /; cat /proc/sys/kernel/random/boot_id; test ! -e /usr/libexec/proxy-guard; test ! -e /etc/config/proxy_guard; echo fresh','base.txt')
  machine.do('set -e; mkdir -p /mnt/qa /mnt/deps /mnt/pg-clients /mnt/service /mnt/mods /mnt/out; mount -o ro /dev/vdb /mnt/qa; mount -o ro /dev/vdc /mnt/deps; mount -o ro /dev/vdd /mnt/pg-clients; mount -o ro /dev/vde /mnt/service; mount -o ro /dev/vdf /mnt/mods; mount /dev/vdg /mnt/out; cd /mnt/qa; sha256sum -c sha256sums','mounts.txt')
  machine.do('sh /mnt/qa/guest/init.sh '+self.client+' >/mnt/out/init.log 2>&1; x=$?; tail -n 12 /mnt/out/init.log; exit $x','init.txt',400)
  self.info['installed']=time.time()
  installed=gline=machine.do("grep '^luci-app-proxy-guard' /mnt/out/packages-after; sha256sum /mnt/qa/luci-app-proxy-guard*","verify.txt")
  assert target in gline and re.search(r'2\.0\.1-r?'+VER[1:]+r'(\s|$)',installed)
  self.info['installed_line']=installed.splitlines()[0];self.record()
  installed_files=machine.do("cd /www/luci-static/resources; sha256sum view/proxy-guard/*.js proxy_guard*.js /usr/lib/lua/luci/i18n/proxy-guard.*.lmo /usr/lib/proxy-guard/fast-watch.uc; uci -q get luci.main.mediaurlbase; /etc/init.d/proxy-guard status; ubus call proxy_guard status","resources.txt")
  for js in P(Q/'src/package/root/www/luci-static/resources').rglob('*.js'):assert hashlib.sha256(js.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.1 (r2)')).hexdigest() in installed_files
  assert re.search(r'"package_release"\s*:\s*2\b',installed_files), 'RPC release mismatch'
  assert re.search(r'"enabled"\s*:\s*false',installed_files), 'expected disabled'
  assert re.search(r'"version"\s*:\s*"2\.0\.1"',installed_files)
  root=Q/'src/package/root'
  for k in [*root.glob('usr/lib/lua/luci/i18n/proxy-guard.*.lmo'),root/'usr/lib/proxy-guard/fast-watch.uc']:
   assert sha(k)+'  /'+str(k.relative_to(root)) in installed_files,k
  assert self.scene=='ui-notices' and self.client=='none'
  loc='/www/luci-static/resources/view/proxy-guard/overview.js'
  applied=machine.do('set -e; sha256sum '+loc+'; cp /mnt/qa/guest/patched-overview.js '+loc+'; chmod 644 '+loc+'; sha256sum '+loc,'overlay.txt')
  assert applied.splitlines()==['08a0deca700fe5073a09fe168491fdce5cdc66bffbbb43bb94873a12a3856eab  '+loc,'34b06f9523b09f86d3540f343d01adb732effb5f9ba293416d8d5f54ba981ef7  '+loc],applied
  self.info['overlay']={'file':loc,'sha256':'34b06f9523b09f86d3540f343d01adb732effb5f9ba293416d8d5f54ba981ef7'}
  self.info['profile']='r2-isolated-UI-copy'
  self.record()
  return machine
 def run(self):
  g=self.launch(self.scene.startswith('ui') or self.scene=='bootpair')
  if self.scene=='smoke':
   g.do("uci show proxy_guard; ubus -v list proxy_guard; ubus -t 10 call proxy_guard status; df -h /",'installed.txt')
   g.do("ip netns list; ip link show; cat /etc/config/uhttpd|grep listen; uci -q get luci.main.lang; nft list tables; cat /proc/uptime",'local.txt')
  elif self.scene=='bootpair':
   from duet import run_pair
   run_pair(self,g)
  elif self.scene.startswith('ui'):
   from ui_run import drive
   drive(self,g)
  else:
   flags=' '.join([self.fw,self.client,self.scene,*self.args])
   g.do('python3 -Bu /mnt/qa/guest/suite.py '+flags+' >/mnt/out/run.log 2>&1; r=$?; tail -c 560 /mnt/out/run.log; exit $r','result.txt',1250)
if __name__=='__main__':
 def interrupt(*a):raise SystemExit(143)
 signal.signal(signal.SIGTERM,interrupt)
 with Case(*sys.argv[1:]) as c:c.run()
 if c.info['result']=='incomplete':sys.exit(2)
