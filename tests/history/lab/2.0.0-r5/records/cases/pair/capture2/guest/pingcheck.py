"""Emit one actual ICMP request per target per second from an isolated LAN client."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from wire import *
import subprocess as sp,re
def pinger(target,v,label):
 n=0;t0=clock()
 while not (D/'ping-end').exists() and clock()<t0+2030:
  n+=1;at=clock();wall=time.time()
  try:
   p=sp.run(['ping','-'+v,'-n','-c','1','-W','1',target],stdout=sp.PIPE,stderr=sp.STDOUT,text=True,timeout=2.7)
   detail=p.stdout.strip();m=re.search(r'time[=<]([0-9.]+)',detail)
   ok=p.returncode==0 and ('1 received'in detail or '1 packets received'in detail)
   write('ping',target=label,ip=target,n=n,start=at,wall=wall,ok=ok,rc=p.returncode,ms=float(m[1])if m else None,sample=detail[-225:]if n==1 or not ok else '')
  except Exception as exc:write('ping',target=label,ip=target,n=n,start=at,wall=wall,ok=False,error=str(exc)[:92])
  time.sleep(max(.001,1.0-(clock()-at)))
if __name__=='__main__':
 with cf.ThreadPoolExecutor(4)as pool:
  th=[pool.submit(pinger,*a)for a in [('9.9.9.20','4','wan4'),('2001:4860:99::20','6','wan6'),('10.77.0.1','4','gateway4'),('fd77:88::1','6','gateway6')]]
  for c in th:c.result()
