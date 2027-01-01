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
Q=SRC.parent
ROOT=P((_lab_root))
assert Q==ROOT/'projects/2.1.0-r8/vm' and Q.stat().st_dev==ROOT.stat().st_dev
LEG=ROOT/'tmp/lab-base'
LAB=LEG/'extended'
VM=ROOT/'vm/proxy-guard'
BROWSER=VM/'browser'
import vmguard
VER=os.environ['PGLABVER']; assert VER in ('2.1.0-r8','2.1.0-r7')
CAND=(P(os.environ['R7']) if VER.endswith('r7') else Q.parent)/'candidate'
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
  if shutil.disk_usage(Q).free<9*2**30+205*2**20 or shutil.disk_usage('/tmp').free<3*2**30:
   time.sleep(3);continue
  if shutil.disk_usage(Q).free<9*2**30:raise RuntimeError('insufficient disk headroom')
  if int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])>11*2**20:
   for i in range(7,-1,-1):
    h=(Q/'staging'/('slot'+str(i))).open('a')
    try:fcntl.flock(h,fcntl.LOCK_EX|fcntl.LOCK_NB);return h
    except BlockingIOError:h.close()
  time.sleep(2)
class Machine:
 def __init__(self,case,fw,disk,drives,peer=False):
  self.case=case;self.fw=fw;self.web=fw=='browser';self.peer=peer
  self.path=case.path/fw;self.path.mkdir()
  self.tmp=case.ram/fw;self.tmp.mkdir()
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
  args=['qemu-system-x86_64','-name','pg210r8-'+self.case.path.name+'-'+self.fw,'-nodefaults','-machine','pc,accel=kvm,smm=off','-cpu','host','-smp','3','-m','2950' if self.web else '2050','-display','none','-nic','none','-netdev','stream,id=only,server='+mode+',addr.type=unix,addr.path='+sockfile,'-device','virtio-net-pci,netdev=only,mac='+mac+',romfile=','-monitor','none','-chardev','socket,id=con,path=ser,server=on,wait=off,logfile='+str(self.path/'console.log'),'-serial','chardev:con','-drive','file=session.qcow2,format=qcow2,if=virtio']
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
  self.ram=P((_lab_root + '/scratch/r8/machine'))/token
  self.info={'code':os.environ['GROUP7'],'variant':VER,'script':str(SRC.relative_to(Q)),'fw':fw,'client':client,'scenario':scene,'args':args,'started':time.time(),'result':'in-progress'}
 def record(self):save(self.path/'case.json',self.info)
 def __enter__(self):
  self.slot=getslot()
  self.path.mkdir();self.tmp.mkdir();self.ram.mkdir()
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
   else:shutil.rmtree(self.tmp);shutil.rmtree(self.ram)
  self.slot.close()
