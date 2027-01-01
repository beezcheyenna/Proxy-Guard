if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,sys,time,os,subprocess,threading,shutil,fcntl
from pathlib import Path as P
from concurrent.futures import ThreadPoolExecutor
exec(P('regression_jobs.py').read_text().split('def run(pair)')[0])
assert len(jobs)==36
old=jobs; jobs=[]
def job(label,cmd,**opts):
 jobs.append((label,['python3','-Bu','vm/'+cmd.split()[0]+'.py',*cmd.split()[1:]],opts))
for i in ('reader','audit'):job('check-'+i,'repaired/launch27 is24 pwxr tproxy cold',TEST_RELOAD=i)
job('boot-is24-x','rebooted/launch27 is24 pwxr tproxy cold')
job('boot-is24-s','rebooted/launch27 is24 pwsr redirect cold')
for fw,code,mode in [('is24','pwxr','ss'),('ow24','p2s','tproxy')]:
 job('renew-'+fw,'renew/route '+fw+' '+code+' candidate '+mode+' 6')
jobs.extend((k,v,{}) for k,v in old[4:6])
for s in ['is24 pwxr redirect toggle','ow24 pwsr tproxy toggle','is24 pwsr redirect upgrade','ow24 pwxr tproxy upgrade','is24 pwxr tproxy cold','ow24 pwsr redirect cold']:
 job('pw27-'+s.replace(' ','-'),'life/launch27 '+s)
jobs.extend((k,v,{}) for k,v in old[:4])
def paired(k,n,num):
 for fw,code,mode in [('is24','pwxr','ss'),('ow24','p2s','tproxy')]:
  for side in (['candidate','prev'] if not n else ['prev','candidate']):
   job(k+str(n)+'-'+fw+'-'+side,('fwproof' if k=='contention' else k)+'/route '+fw+' '+code+' '+side+' '+mode+' '+str(num),PGLABVER='2.1.0-r1' if side=='prev' else '2.1.0-r5')
paired('synced',0,6)
for i in range(2):job('stress-'+str(i),'stress27/launch27 is24 pwxr tproxy cold')
jobs.extend((k,v,{}) for k,v in old[6:12])
paired('synced',1,6)
for fw,code in [('is24','pwxr'),('ow24','pwsr')]:job('policy-'+fw,'policy27/launch27 '+fw+' '+code+' tproxy cold')
jobs.extend((k,v,{}) for k,v in old[12:20])
paired('contention',0,4)
job('is24-nkr-restart','life/route is24 nkr candidate restart')
jobs.extend((k,v,{}) for k,v in old[20:])
for k in ['extended','strict27']:
 for i in range(2):job(k+str(i),k+'/launch27 is24 pwxr tproxy cold')
job('timing-extra','life/clocktest is24 fresh')
# Verify a representative of each client and credential path first.
for n in range(3):job('ss-traced-'+str(n),'traced/route is24 pwxr candidate ss 12')
job('blocktime','blocktime/route is24 pwxr candidate ss 12')
first=['is24-pwxr-ss','ow24-p2s-tproxy','is24-nkr-tun','is24-hpr-jail','is24-ocr-measure','is24-fresh','ow24-isolated_auth','check-reader','check-audit','boot-is24-x','boot-is24-s','renew-is24','renew-ow24','is24-isolated_auth','ow24-fresh','stress-0','stress-1']
first+=['blocktime','ss-traced-0','ss-traced-1','ss-traced-2','extended0','extended1','strict270','strict271']
assert set(first)<=set(x[0]for x in jobs),set(first)-set(x[0]for x in jobs)
jobs.sort(key=lambda row:first.index(row[0]) if row[0]in first else len(first))
assert len(set(i[0] for i in jobs))==len(jobs)
lock=threading.Lock()
def log(*args):
 with lock:print(time.strftime('%FT%TZ',time.gmtime()),*args,flush=True)
def run(row):
 name,cmd,env=row
 while shutil.disk_usage('.').free<10*2**30+150000000:time.sleep(5)
 start=time.monotonic()
 log('start',name)
 with (P('logs')/(name+'.log')).open('x') as f:
  r=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT,env={**os.environ,**env})
 log('end',name,r.returncode,round(time.monotonic()-start))
 return r.returncode
if __name__=='__main__':
 log('total',len(jobs))
 with ThreadPoolExecutor(max_workers=8) as pool:results=list(pool.map(run,jobs))
 log('PASSED',results.count(0),'of',len(results));sys.exit(any(results))
