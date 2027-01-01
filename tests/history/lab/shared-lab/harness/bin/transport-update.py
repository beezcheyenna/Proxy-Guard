if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
p=Path('bin/lab.py')
s=p.read_text().replace('import shlex,','import threading,shlex,')
s=s.replace("'hubport,id=private,hubid=0'","'stream,id=private,server=on,addr.type=unix,addr.path=lan.sock'")
s=s.replace("  self.rec['kvm']=self.qmp", """  if not getattr(self,'peer',False):
   self.sink=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sink.connect(str(self.w/'lan.sock'))
   def drain(sock):
    try:
     while sock.recv(65536):pass
    except OSError:pass
    finally:sock.close()
   threading.Thread(target=drain,args=(self.sink,),daemon=True).start()
  self.rec['kvm']=self.qmp""")
s=s.replace("    self.serial.sendall(b'\\r'); last=time.monotonic()", """    self.serial.sendall(b'\\r'); last=time.monotonic()
    if b':~#' not in buf and b'root@' not in buf:
     last-=2
     continue
    self.serial.sendall(b'\\x03\\r');time.sleep(.15)""")
p.write_text(s)
