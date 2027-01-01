#!/usr/bin/python3
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import threading,shlex,argparse,contextlib,fcntl,hashlib,json,os,re,secrets,select,shutil,socket,subprocess as sp,sys,time,uuid,signal
from pathlib import Path as P
D,V,C,O,T=[P(os.environ[k]) for k in ['p','v','c','out','TMPDIR']]
FW=('ow24','ow25','im24','im25','is24','is25')
run=lambda *a,**kw:sp.run(list(map(str,a)),check=True,**kw)
def sha(f):
 with f.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
def check(ok,why):
 if not ok:raise RuntimeError(why)
def save(path,obj):
 tmp=path.with_suffix('.tmp'+str(os.getpid()));tmp.write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n');tmp.replace(path)
def now():return time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())
def data(path):
 check(path.resolve()==path.absolute() and path.stat().st_dev==V.stat().st_dev,'not on data disk '+str(path))
def preflight():
 check(shutil.disk_usage(V).free>12*2**30,'less than 12 GiB on data disk')
 check(os.access('/dev/kvm',os.R_OK|os.W_OK),'KVM unavailable, refusing fallback')
 with open('/dev/kvm','rb',buffering=0) as kvm: check(fcntl.ioctl(kvm,0xae00,0)==12,'KVM API mismatch')
def slot():
 while True:
  avail=int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])
  control=P(os.environ['R'])/'opt/pg13/job-cap'
  ceiling=int(control.read_text()) if control.exists() else 16
  check(12<=ceiling<=36,'invalid job cap')
  if avail<9*1024**2 or shutil.disk_usage(V).free<16*2**30:
   time.sleep(3)
   continue
  choices=range(ceiling)
  # The browser needs the router and a browser VM together. Reserve their pair
  # and a single emulation seat without raising the shared concurrency limit.
  if ceiling>=27 and (control.parent/'split-ready19').exists():
   entry=P(sys.argv[0]).name
   if entry in ('runner.py','runner-extra3.py','w-runstandard.py','y-runner10.py'):
    choices=(24,25)
   elif entry in ('armboot.py','arm_active.py','arm_compact.py','arm_reduced.py'):
    choices=(35,)
   else:
    choices=(*range(24),*range(27,min(ceiling,35)))
  if ceiling>=29 and (control.parent/'timing-seat19').exists():
   choices=(28,) if os.environ.get('PG_WITNESS_19')=='1' else tuple(i for i in choices if i!=28)
  common=control.parent/'common-limit19'
  if common.exists():
   cap=int(common.read_text())
   check(12<=cap<=24,'invalid pool size')
   choices=tuple(i for i in choices if i<cap or i>=24)
  for i in choices:
   f=(P(os.environ['R'])/'vm/run'/('slot'+str(i))).open('a')
   try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB);return f
   except BlockingIOError:f.close()
  time.sleep(.75)
  preflight()
class Guest:
 def __init__(self,fw,role,base,media=(),cpu=3,mem=1536,bucket="setup"):
  preflight(); self.fw=fw;self.slot=slot();self.proc=None;self.base=base
  self.id=f'{fw}-{role}-{now()}-{secrets.token_hex(3)}'
  self.w=V/'run'/self.id[-23:];self.w.mkdir()
  self.ev=O/bucket/self.id;self.ev.mkdir(parents=True)
  self.disk=self.w/'overlay.qcow2'
  data(base);check(not base.stat().st_mode&0o222,'base writable')
  for m in media:data(m)
  self.args=['qemu-system-x86_64','-name','pglab-'+self.id,'-machine','pc,accel=kvm,smm=off','-cpu','host','-smp',str(cpu),'-m',str(mem),'-nodefaults','-display','none','-monitor','none','-no-reboot','-nic','none','-netdev','stream,id=private,server=on,addr.type=unix,addr.path=lan.sock','-device','virtio-net-pci,netdev=private,mac=02:00:5e:01:01:01,romfile=','-qmp','unix:qmp.sock,server=on,wait=off','-chardev',f'socket,id=ser,path=console.sock,server=on,wait=off,logfile={self.ev}/console.log','-serial','chardev:ser','-drive','if=virtio,format=qcow2,file=overlay.qcow2']
  for m in media:self.args.extend(['-drive',f'if=virtio,format=raw,readonly=on,file={m}'])
  self.rec=dict(id=self.id,role=role,fw=fw,base=str(base),command=self.args,created=time.time(),ok=False)
  save(self.ev/'manifest.json',self.rec)
  print(self.id,flush=True)
 def qmp(self,command):
  with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as q:
   q.settimeout(5);q.connect(str(self.w/'qmp.sock'));f=q.makefile('rb')
   check('QMP' in json.loads(f.readline()),'QMP greeting')
   for name in ['qmp_capabilities',command]:
    q.sendall(json.dumps(dict(execute=name)).encode()+b'\n')
    while True:
     r=json.loads(f.readline())
     if 'event' in r:continue
     check('return' in r,str(r));break
   return r['return']
 def boot(self):
  run('qemu-img','create','-q','-f','qcow2','-F',self.base.suffix[1:],'-b',self.base,self.disk)
  if self.fw=="browser":run("qemu-img","resize","-q",self.disk,"12G")
  with (self.ev/'qemu.log').open('wb') as f:
   launch=self.args
   placement=P(os.environ['R'])/'opt/pg13/placement'
   if placement.exists() and placement.read_text().strip()=='balance' and self.fw in FW:
    limit=os.sched_getaffinity(0)
    if os.environ.get('PG_WITNESS_19')=='1':
     check(limit=={14,15},'unexpected control VM CPU selection')
     self.rec['trial_host_mask']=sorted(limit)
    if limit==set(range(40)):
     anon=[int(P('/sys/devices/system/node/node'+str(i)+'/meminfo').read_text().split('AnonPages:')[1].split()[0]) for i in (0,1)]
     cpus='0-13,20-31' if (placement.parent/'timing-seat19').exists() else '0-15,20-31'
     plan=['/usr/bin/numactl','--physcpubind='+cpus]
     if abs(anon[1]-anon[0])>1024**2:plan.append('--preferred='+str(anon.index(min(anon))))
     self.rec['guest_placement']=plan[1:];launch=plan+self.args
   self.proc=sp.Popen(launch,stdin=sp.DEVNULL,stdout=f,stderr=f,cwd=self.w,start_new_session=True)
  self.rec.update(pid=self.proc.pid,start=time.time())
  self.serial=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.serial.settimeout(3)
  for i in range(100):
   if self.proc.poll()!=None:raise RuntimeError((self.ev/'qemu.log').read_text()[-300:])
   try:self.serial.connect(str(self.w/'console.sock'));break
   except OSError:time.sleep(.1)
  if not getattr(self,'peer',False):
   self.sink=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
   for attempt in range(160):
    try:self.sink.connect(str(self.w/'lan.sock'));break
    except (FileNotFoundError,ConnectionRefusedError):
     if self.proc.poll()!=None or attempt==159:raise
     time.sleep(.08)
   def drain(sock):
    try:
     while sock.recv(65536):pass
    except OSError:pass
    finally:sock.close()
   threading.Thread(target=drain,args=(self.sink,),daemon=True).start()
  self.rec['kvm']=self.qmp('query-kvm');check(self.rec['kvm']['enabled'],'KVM not enabled')
  save(self.ev/'manifest.json',self.rec)
  start=time.monotonic();last=0;buf=b'';grub=False
  while time.monotonic()-start<165:
   chunk=self.read(.4);buf=(buf+chunk)[-65536:]
   if not grub and b'GRUB' in buf and b'Linux version' not in buf and time.monotonic()-start>1:
    self.serial.sendall(b'\r');grub=True
   if time.monotonic()-last>3 and (b'activate this console' in buf or b'init complete' in buf or b':~#' in buf or time.monotonic()-start>25):
    self.serial.sendall(b'\r'); last=time.monotonic()
    if b':~#' not in buf and b'root@' not in buf:
     last-=2
     continue
    self.serial.sendall(b'\x03\r');time.sleep(.15)
    try:
     r,s=self.cmd('test $(id -u) = 0 && test -r /etc/os-release && test -b /dev/vdd' if self.fw=='browser' else 'test -S /var/run/ubus/ubus.sock && test -r /etc/openwrt_release && ubus -t 3 list session | grep -qx session && dmesg -n 1',6)
     if r==0:
      self.rec['ready_seconds']=round(time.monotonic()-start,2)
      return
    except TimeoutError:pass
  raise TimeoutError('waiting for serial shell')
 def read(self,timeout):
  if self.proc.poll()!=None:raise RuntimeError('VM exited')
  if not select.select([self.serial],[],[],max(.01,timeout))[0]:return b''
  data=self.serial.recv(65536)
  if not data:raise RuntimeError('end of serial data')
  return data
 def cmd(self,cmd,timeout=60):
  key=secrets.token_hex(6)
  if len(cmd.encode())>380 or '\n' in cmd:
   f='/tmp/pgcmd-'+key
   for i in range(0,len(cmd),175):
    chunk=cmd[i:i+175]
    if '\n' in chunk:raise ValueError('newlines in serial commands')
    ret,_=self.cmd("printf '%s' "+shlex.quote(chunk)+(' >>' if i else ' >')+f,15)
    check(ret==0,'stage guest command')
   return self.cmd('sh '+f+'; r=$?; rm -f '+f+'; exit $r',timeout)
  msg="printf '\\n%s%s\\n' START "+key+"; ( "+cmd+" ); x=$?; printf '\\n%s%s=%d\\n' END "+key+' "$x"\r'
  check(len(msg.encode())<940 and '\n' not in msg,'too long')
  self.serial.sendall(msg.encode());stop=time.monotonic()+timeout;data=b''
  while time.monotonic()<stop:
   data+=self.read(min(.6,stop-time.monotonic()))
   m=re.search(b'END'+key.encode()+br'=(\d+)\r*\n',data)
   if m:
    v=data[:m.start()].split(b'START'+key.encode())[-1].replace(b'\r',b'').decode('utf-8','replace').strip()
    return int(m[1]),v
  raise TimeoutError('serial command timeout')
 def do(self,cmd,path=None,timeout=60):
  rc,s=self.cmd(cmd,timeout)
  if path:(self.ev/path).write_text(s+'\n')
  check(rc==0,'guest rc='+str(rc)+' '+s[-300:])
  return s
 def inventory(self):
  self.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; test "$(cat /sys/class/net/eth0/address)" = 02:00:5e:01:01:01; cat /etc/openwrt_release; uname -r; cat /proc/sys/kernel/random/boot_id; ls /sys/class/net; df -h /; cat /proc/uptime','identity.txt')
  self.do('if command -v apk >/dev/null; then apk --no-network list --installed;else opkg list-installed; fi','installed.txt',70)
  self.do('cat /etc/opkg/distfeeds.conf /etc/apk/repositories.d/distfeeds.list /etc/apk/repositories 2>/dev/null || :','feeds.txt')
 def stop(self):
  if self.proc and self.proc.poll() is None:
   try:
    self.cmd('sync',38);self.serial.sendall(b'poweroff\r');deadline=time.monotonic()+90
    while self.proc.poll() is None and time.monotonic()<deadline:
     try:self.read(.4)
     except (RuntimeError,OSError):break
    self.proc.wait(31);self.rec['powered_off']=True
   except Exception as exc:
    self.rec['shutdown_detail']=str(exc)[-165:]
    if b'reboot: Power down' in (self.ev/'console.log').read_bytes()[-1700:]:
     try:self.proc.wait(24)
     except sp.TimeoutExpired:pass
     if self.proc.poll()==0:self.rec['powered_off']=True
    if self.proc.poll() is None:
     try:self.qmp('quit');self.proc.wait(7)
     except Exception:
      self.proc.terminate()
      try:self.proc.wait(10)
      except sp.TimeoutExpired:self.proc.kill();self.proc.wait()
  self.rec.update(stopped=self.proc is None or self.proc.poll()!=None,end=time.time(),status=self.proc.returncode if self.proc else None)
  save(self.ev/'manifest.json',self.rec)
  self.slot.close()
def main():
 parser=argparse.ArgumentParser();parser.add_argument('action',choices=['inventory']);parser.add_argument('fw',choices=FW)
 a=parser.parse_args();g=Guest(a.fw,a.action,V/'base'/(a.fw+'.raw'))
 try:
  g.boot();g.inventory();g.rec['ok']=True
 except BaseException as e:g.rec['error']=str(e);raise
 finally:g.stop()
 print(json.dumps({k:g.rec.get(k) for k in ['id','ok','ready_seconds','kvm','stopped']}))
if __name__=='__main__':
 signal.signal(signal.SIGTERM,lambda *a:sys.exit(143))
 main()
