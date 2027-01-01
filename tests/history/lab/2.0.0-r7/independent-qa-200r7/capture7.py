if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil,json,ast,os
assert P.cwd().name=='2.0.0-r7'
names=['base','srv','timers','standard','edges']
for k in names:
 s=P('scripts')/k;d=s.with_name(k+'r')
 shutil.copytree(s,d)
 guest=d/'guest/suite.py'
 text=guest.read_text()
 before="s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4194304);s.bind((0,1<<6))"
 assert before in text
 text=text.replace(before,"""s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4194304)
   # Set the private observer's receive buffer only, leaving system defaults intact.
   prior=s.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF)
   try:
    if prior<4194304:s.setsockopt(socket.SOL_SOCKET,getattr(socket,'SO_RCVBUFFORCE',33),4194304)
   except OSError:pass
   write('receiver',prior=prior,actual=s.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF))
   s.bind((0,1<<6))""")
 ast.parse(text);guest.write_text(text)
changes=[]
for p in sorted(P('plans').glob('*.queue')):
 data=p.read_text().splitlines();out=[]
 for line in data:
  if not line or line.startswith('#'):out.append(line);continue
  args=line.split()
  if args[2] in names and not P('logs/jobs',args[0]+'.log').exists():
   changes.append([args[0],args[2],args[2]+'r']);args[2]+='r'
  out.append(' '.join(args))
 if out!=data:
  shutil.copy2(p,P('inventory')/(p.name+'.prebuffer'))
  t=p.with_suffix('.temp');t.write_text('\n'.join(out)+'\n');t.replace(p)
P('inventory/observer.json').write_text(json.dumps(changes,indent=1))
print('future only',len(changes))

