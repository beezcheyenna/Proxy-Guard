if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,sys,time,collections,subprocess
M=P(P('logs/work').read_text().strip())
for root in ['pw27','extra27','stress27','strict27','policy27','vm','client','renew','load','series','synced','ui/vm']:
 c=collections.Counter();q=[]
 for f in sorted(P(root,'runs').glob('*/case.json')):
  a=json.loads(f.read_text());c[a['result']]+=1
  if a['result']=='in-progress':
   fw=a['fw'];k=f.parent.name[-8:];info=a.get(fw,{});age=round(time.time()-info['started']) if info.get('started') else '-'
   msg=str(age)
   d=M/'machine'/k/fw/'out.raw'
   if d.is_file() and root not in ('pw27','extra27','stress27','strict27','policy27','vm') and age!='-' and age>30:
    data=subprocess.run(['debugfs','-c','-R','cat /measure.log',str(d)],capture_output=True).stdout.replace(b'\0',b'').decode(errors='replace')
    stages=[v for v in data.splitlines() if 'round ' in v or 'trial' in v or 'PASS' in v]
    if stages:msg=msg+':'+stages[-1][:30]
   q.append(f"{fw}-{a['client']}-{a['scenario'].removesuffix('-candidate')} {msg}")
 if c:print(root,str(c['executed'])+'/'+str(sum(c.values())),('fail='+str(c['incomplete']) if c['incomplete'] else ''),', '.join(q))
print('free MiB',int(os.statvfs('.').f_bavail*os.statvfs('.').f_frsize/2**20))

