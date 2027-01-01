if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys,subprocess as sp,time,concurrent.futures as cf,json,os
phase=sys.argv[1];n=int(sys.argv[2])
jobs=[]
clients='pwxr pwsr p2x p2s ocr nkr hpr'.split()
if phase=='main':
 for c in 'p2x hpr ocr p2s'.split():jobs.append(['ow25',c,'cycle','vless','tcp'])
 for c,mode in [('pwxr','tproxy'),('pwsr','tproxy'),('nkr','tun'),('ocr','tun'),('hpr','tun'),('hpr','stock'),('pwxr','stockcore'),('nkr','stockcore')]:jobs.append(['ow25',c,'cycle','vless','tcp',mode])
elif phase=='other':
 for fw in ['ow24','im25','is25','im24','is24']:
  for c in clients:jobs.append([fw,c,'cycle','vless','tcp'])
elif phase=='feature':
 for scene in ['textgood','exitext','web','service','flow','schedule','delay','tolerance','monitor','dualstage','dnsudp','restart','textweb','textbad','webstrict','sensitive','interval','settle']:
  jobs.append(['ow25','pwxr',scene,'vless','tcp'])
 for c in ['p2x','pwsr','p2s','nkr','ocr','hpr']:jobs.append(['ow25',c,'restart','vless','tcp'])
elif phase=='house':
 for scene in ['house','houseweb']:jobs.append(['ow25','pwxr',scene,'vless','tcp','native','ping','180'])
elif phase=='pair':
 for mode in ['swap','normal','trial']:jobs.append(['ow25','pwxr','bootpair',mode])
else:jobs=[s.split()for s in P('plans/'+phase).read_text().splitlines() if s.strip()]
def run(it):
 i,args=it
 while os.getloadavg()[0]>25 or int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])<11*2**20:time.sleep(2)
 code=phase+'-%02d'%i
 sp.run(['bash','one.sh',code,*args])
P('logs/'+phase+'.json').write_text(json.dumps(jobs))
with cf.ThreadPoolExecutor(n) as e:list(e.map(run,enumerate(jobs)))
