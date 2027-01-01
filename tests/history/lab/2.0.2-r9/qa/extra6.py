if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,subprocess as sp,time,json,concurrent.futures as cf
from pathlib import Path as P
jobs=[['extra-'+scene,'bash','one','extra-'+scene,'ow24',client,scene,'vless','tcp',*options] for scene,client,options in [('autodetect','pwxr',[]),('manualxy','pwxr',[]),('webstrict','pwxr',['reverse']),('sensitive','pwxr',['reverse']),('compareweb','pwxr',['reverse']),('restart','p2x',[])]]
P('logs/extra6.json').write_text(json.dumps(jobs,indent=1))
def go(row):
 key,*cmd=row
 while os.getloadavg()[0]>25 or int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])<11*2**20:time.sleep(4)
 with open('logs/'+key+'.task','x')as f:rc=sp.run(cmd,stdout=f,stderr=sp.STDOUT)
 print(time.strftime('%H:%M:%S'),key,rc,flush=True)
with cf.ThreadPoolExecutor(3)as pool:list(pool.map(go,jobs))
