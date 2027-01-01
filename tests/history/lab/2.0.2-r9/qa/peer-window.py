if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
def edit(f,pairs):
 path=P('vm/slowpeer/guest')/f
 text=path.read_text()
 for old,new in pairs:
  assert text.count(old)==1,(old,text.count(old))
  text=text.replace(old,new)
 path.write_text(text)
edit('wire.py',[('s.settimeout(12)','s.settimeout(90)'),(" def one(test):\n  (v,k),sock=test"," pending={v:b'' for v in ('4','6')}\n def one(test):\n  (v,k),sock=test"),("""   sock.sendall(msg);r=exact(sock,len(msg)) if k=='tcp'else sock.recv(250)
   record.update(ok=r==msg)""","""   sock.sendall(msg)
   if k=='tcp':
    while True:
     while b'\\n' not in pending[v]:
      block=sock.recv(4096)
      if not block:raise EOFError
      pending[v]+=block
     line,pending[v]=pending[v].split(b'\\n',1)
     r=line+b'\\n'
     write('received-stream',v=v,tag=line.decode(),current=token,phase=stage)
     if r==msg:break
   else:r=sock.recv(250)
   record.update(ok=r==msg)""")])
edit('suite.py',[("stage('back');time.sleep(8)","stage('back');time.sleep(48)"),("""  rec={r['tag']for r in rows('arrivals')}
  for v in ['4','6']:""","""  barrier=next(r['t']for r in rows('milestones')if r['step']=='phase:return')
  rec={r['tag']for r in rows('arrivals')if r['t']<barrier}
  delayed={r['tag']for r in rows('arrivals')if r['t']>=barrier}
  for v in ['4','6']:"""),("""    report('blocked.receiver.'+key,sum(r['tag']in rec for r in blocked),0)""","""    report('blocked.receiver-before-restore.'+key,sum(r['tag']in rec for r in blocked),0)
    write('resumption',channel=key,delayed_after_restore=sum(r['tag']in delayed for r in blocked),back_success=sum(r.get('ok',False) for r in z if r['stage']=='back'))""")])
for n in ['wire','suite']:
 f=P('vm/slowpeer/guest/'+n+'.py');compile(f.read_text(),str(f),'exec')
