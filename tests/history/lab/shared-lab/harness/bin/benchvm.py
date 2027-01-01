if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from lab import *
class BenchGuest(Guest):
 def boot(self):
  run('qemu-img','create','-q','-f','qcow2','-F',self.base.suffix[1:],'-b',self.base,self.disk)
  if self.fw=="browser":run("qemu-img","resize","-q",self.disk,"12G")
  with (self.ev/'qemu.log').open('wb') as f:
   self.proc=sp.Popen(self.args,stdin=sp.DEVNULL,stdout=f,stderr=f,cwd=self.w,start_new_session=True)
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
  self.rec['kvm']=self.qmp('query-kvm');check(self.rec['kvm']['enabled']==(self.accel=='kvm'),'unexpected acceleration mode')
  save(self.ev/'manifest.json',self.rec)
  start=time.monotonic();last=0;buf=b'';grub=False
  while time.monotonic()-start<430:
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
