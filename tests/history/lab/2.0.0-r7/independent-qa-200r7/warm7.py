if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
kit=P('scripts/warm7');shutil.copytree('scripts/baser',kit)
p=kit/'guest/wire.py';s=p.read_text()
old="def stream(s,a):\n with s:\n  s.settimeout(12)"
assert s.count(old)==1
s=s.replace(old,old.replace('(12)','(145)'))
old="""   sock.sendall(msg);r=exact(sock,len(msg)) if k=='tcp'else sock.recv(250)
   record.update(ok=r==msg)"""
assert old in s
s=s.replace(old,"""   sock.sendall(msg);deadline=clock()+2.1
   if k=='udp':r=sock.recv(250)
   else:
    buf=carry.setdefault(v,bytearray())
    while True:
     if b'\\n'not in buf:
      sock.settimeout(max(.01,deadline-clock()))
      block=sock.recv(4096)
      if not block:raise EOFError
      buf.extend(block)
     if b'\\n'in buf:
      n=buf.index(10)+1;r=bytes(buf[:n]);del buf[:n]
      if r==msg:break
      write('late-warm7',wanted=tag,received=r.decode('ascii','replace').strip(),stage=stage)
     if clock()>=deadline:raise TimeoutError
    sock.settimeout(2.1)
   record.update(ok=r==msg)""")
s=s.replace('def warm(name):\n sockets={}', 'def warm(name):\n sockets={};carry={}')
compile(s,'wire.py','exec');p.write_text(s)
p=kit/'guest/suite.py';s=p.read_text();assert s.count("stage('back');time.sleep(8)")==1
s=s.replace("stage('back');time.sleep(8)","stage('back');time.sleep(46)")
compile(s,'suite.py','exec');p.write_text(s)

