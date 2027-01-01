if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,sys,time,json,signal
o=P(os.environ['out']);w=P(os.environ['W'])
assert w==P.cwd() and o==w/'artifacts'/os.environ['tag']
for key in sys.argv[1:]:
 f=o/'campaigns'/key/'progress.json'
 assert (f.parent/'pause').is_file()
 t=json.loads(f.read_text())
 if any(r['state']=='running' for r in t):print(key,'still running');continue
 ids=[]
 for d in P('/proc').glob('[0-9]*'):
  try:
   if (d/'cwd').resolve()!=w:continue
   cmd=d.joinpath('cmdline').read_bytes().decode().split('\0')
   if cmd[:3]!=['python3','-Bu','bin/campaign.py'] or cmd[5]!=key:continue
   if ('out='+str(o)).encode() not in d.joinpath('environ').read_bytes().split(b'\0'):continue
   assert not any(v.read_text().strip()for v in d.glob('task/*/children'))
   ids.append(int(d.name))
  except (OSError,UnicodeDecodeError):continue
 if len(ids)==1:
  os.kill(ids[0],signal.SIGTERM)
  (f.parent/'superseded.json').write_text(json.dumps(dict(time=time.time(),runner=ids[0],state='superseded at job boundary after policy cleanup fix',completed=sum(x['state'] in ('passed','review') for x in t))))
  print(key,'retired',ids[0])
 else:print(key,'inactive',len(ids))
