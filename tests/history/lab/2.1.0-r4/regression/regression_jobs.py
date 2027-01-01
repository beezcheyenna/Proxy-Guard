if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import time,os,subprocess,shutil,sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path as P
os.umask(0o077)
os.environ['PGLABVER']='2.1.0-r4'
import threading
output_lock=threading.Lock()
jobs=[]
for kind in ['fresh','upgrade']:
 for fw in ['is24','ow24']:
  jobs.append((fw+'-'+kind,['python3','-Bu','vm/life/test.py',fw,kind]))
for lane,n in [('series','12'),('load','6')]:
 for fw,code,mode in [('is24','pwxr','ss'),('ow24','p2s','tproxy')]:
  jobs.append((lane+'-'+fw, ['python3','-Bu','vm/'+lane+'/route.py',fw,code,'candidate',mode,n]))
for mode,arg in [('isolated_auth','authenticated'),('cache','cache')]:
 for fw in ['ow24','is24']:
  jobs.append((fw+'-'+mode,['python3','-Bu','vm/life/'+mode+'.py',fw,arg]))
for spec in """ss:is24-pwxr tproxy:ow24-p2s lock:is24-pwxr lock:ow24-ocr lock:ow24-p2x update:is24-pwxr update:ow24-p2x update:ow24-pwsr
hy:ow24-pwxr jail:is24-hpr measure:ow24-hpr naive:ow24-pwxr tun:is24-nkr
measure:is24-ocr measure:ow24-pwxr modes:ow24-nkr restart:is24-hpr restart:ow24-nkr standard:is24-pwxr
allmgr:ow24-ocr busy:is24-p2x observe:ow24-nkr reload:is24-pwxr reload:ow24-p2x""".split():
 mode,pair=spec.split(':');fw,code=pair.split('-')
 jobs.append((pair+'-'+mode,['python3','-Bu','vm/'+('fwtest' if mode=='reload'else'life')+'/route.py',fw,code,'candidate',mode]))
def run(pair):
 label,cmd=pair
 while shutil.disk_usage('.').free<10*2**30+150000000:time.sleep(3)
 now=time.monotonic()
 with output_lock:print(time.strftime('%FT%TZ',time.gmtime()),'start',label,flush=True)
 with (P('logs')/(label+'.log')).open('x') as f:
  r=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT)
 with output_lock:print(time.strftime('%FT%TZ',time.gmtime()),'end',label,r.returncode,round(time.monotonic()-now),flush=True)
 return r.returncode
assert len(jobs)==len(set(n for n,_ in jobs))==36
with ThreadPoolExecutor(max_workers=6) as pool:
 results=list(pool.map(run,jobs))
print('PASSED',results.count(0),'of',len(results))
sys.exit(any(results))
