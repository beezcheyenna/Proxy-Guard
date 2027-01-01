if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import sys,subprocess as sp,os,json,time,concurrent.futures as cf
from pathlib import Path as P
name=sys.argv[1]; jobs=[]
def network(code,fw,client,scene,*rest):
 jobs.append([code, 'bash','one',code,fw,client,scene,'vless','tcp',*map(str,rest)])
def life(fw,scene):
 jobs.append(['life-'+fw+'-'+scene,'python3','-Bu','vm/life/host.py',fw+':'+scene])
if name=='matrix':
 for client in 'pwxr p2x pwsr p2s ocr hpr nkr'.split():
  for fw in ['is24','im24','ow24']:
   if (client,fw)!=('p2x','ow24'):network('matrix-'+fw+'-'+client,fw,client,'cycle')
elif name=='start':
 for fw in ['is24','im24']:life(fw,'fresh')
 for fw in ['ow24','is24','im24']:life(fw,'previous')
 for s in ('awaiting_user','confirmed_decision','interrupted_rollback','unreadable_journal'):life('ow24','boot-'+s)
 for s in ('natural','hold','committed','rollback','unreadable'):life('ow24','pending-'+s)
elif name=='trace':
 for mode,repeats,setting in [('guard',3,['aligned']),('monitor',2,[]),('off',2,[])]:
  network('trace-'+mode,'ow24','p2x','reload',mode,repeats,3,*setting)
 network('trace-rate','ow24','pwxr','rate','guard',1,3)
 network('trace-fixed','ow24','pwxr','rate','guard',1,3,'fixed')
elif name=='features':
 for s in 'schedule overlap scope web monitor service rollback cancel restart interval exit manual udp observe dnsudp flow dualstage delay multiusers settle textgood'.split():
  network('test-'+s,'ow24','pwxr',s)
elif name=='plus':
 for c,mode in [('pwxr','tproxy'),('pwsr','tproxy'),('nkr','tun'),('ocr','tun'),('hpr','tun'),('hpr','stock')]:
  network('mode-'+c+'-'+mode,'ow24',c,'cycle',mode)
 for s in ['house','houseweb']:network('steady-'+s,'ow24','pwxr',s,'native','ping','180')
else:raise RuntimeError(name)
def run(row):
 code,*cmd=row
 while os.getloadavg()[0]>25 or int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])<11*2**20:time.sleep(3)
 with open('logs/'+code+'.task','x') as f:r=sp.run(cmd,stdout=f,stderr=sp.STDOUT)
 print(time.strftime('%H:%M:%S'),code,r.returncode,flush=True)
 if r.returncode and code.startswith(('matrix','life')) and not any(a.endswith(' 0') for a in P('logs/'+name+'.out').read_text().splitlines()) and len(P('logs/'+name+'.out').read_text().splitlines())>=3:P('logs/'+name+'.halt').touch()
 while P('logs/'+name+'.halt').exists():time.sleep(8)
P('logs/'+name+'.json').write_text(json.dumps(jobs,indent=1))
with cf.ThreadPoolExecutor(int(sys.argv[2]))as e:list(e.map(run,jobs))
