if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')



import ssl,time,subprocess as sp,contextlib,traceback
source=w/'net-v17';script=source/'check_descriptors.py'
assert sha(script)=='b89331ce1ebeb1d55954132882602e35e88e76ecc99fa98f1a4efd3857f115e6'
assert sha(source/'tests/net_loopback.py')==sha(w/'src/tests/net_loopback.py')=='4608f7e74af88cb2d7762661165fdf3a2e4591039c98303c1ea69f65e327f4c6'
assert sha(source/'proxy_guard_native.so')=='b81aa1c45eebbf0ba0830ce72f7d10f6c0acaf0587c095bbd457ba5d7f0f3cdd'
records=w/'build/tls-times22'
pools={'batch':set(range(16))|set(range(20,32)),'steady':set(range(16,20))|set(range(32,40))}
def sample(label,mode,seq):
 assert mode in ('instrumented','direct')
 os.sched_setaffinity(0,pools[label])
 path=records/(seq+'.json')
 assert re.fullmatch('[0-9]{3}',seq) and not path.exists()
 os.chdir(source);sys.path.insert(0,'tests')
 os.environ.update(PG_SOURCE=str(source),LUA_PATH=str(source)+'/package/root/usr/lib/?.lua;;',LUA_CPATH=str(source)+'/?.so;;')
 import net_loopback
 code=script.read_text()
 assert (net_loopback.PRELUDE+code.split('code=test.PRELUDE+"""',1)[1].split('"""')[0]).splitlines()[20]=="assert(request('ok').rc==0)"
 if mode=='direct':
  first=code.index("['valgrind',");last=code.index("'lua5.1','-']",first)
  code=code[:first]+'['+code[last:]
 assert ('valgrind'in code)==(mode=='instrumented')
 source_fn=ssl.SSLContext.wrap_socket
 probes=[]
 def wrapped(self,sock,*a,**kw):
  assert kw.get('server_side') and sock.gettimeout()==3
  now=time.monotonic();entry=[time.time(),None,False,None];probes.append(entry)
  try:
   result=source_fn(self,sock,*a,**kw);entry[2]=True;return result
  except BaseException as e:
   entry[3]=type(e).__name__;raise
  finally:entry[1]=round((time.monotonic()-now)*1e3,4)
 ssl.SSLContext.wrap_socket=wrapped
 t0=time.monotonic();start=time.time();ok=False
 try:
  exec(compile(code,str(script),'exec'),{'__name__':'__main__','__file__':str(script)})
  ok=True
 finally:
  data=dict(start=start,label=label,mode=mode,ok=ok,handshakes=probes,elapsed=round(time.monotonic()-t0,4))
  path.write_text(json.dumps(data)+'\n')
def execute():
 records.mkdir()
 n=0
 for j in range(12):
  for label in (['batch','steady']if j%2==0 else ['steady','batch']):
   for mode in (['direct','instrumented','direct','direct'] if j%2==0 else ['direct','direct','instrumented','direct']):
    n+=1;seq=str(n).zfill(3)
    logf=records/(seq+'.log')
    with logf.open('xb')as lf:
     run=sp.run([sys.executable,'-B',str(w/'bin/tlsTime22.py'),label,mode,seq],stdout=lf,stderr=sp.STDOUT,stdin=sp.DEVNULL,timeout=100)
    if not logf.with_suffix('.json').exists():raise AssertionError(logf.read_text()[-300:])
    v=read(logf.with_suffix('.json'))
    assert v['ok']==(run.returncode==0)
    if run.returncode or mode=='instrumented':print(seq,label,mode,v['ok'],str(v['handshakes'][:1]),flush=True)
def finish():
 rows=[]
 for i in range(1,97):
  id=str(i).zfill(3);a=records/(id+'.json');b=records/(id+'.log')
  data=read(a);raw=b.read_text();v=data['handshakes'];mode=data['mode'];ok=data['ok']
  assert v and all(r[1]>0 for r in v)
  if mode=='instrumented':
   assert 'ERROR SUMMARY: 0 errors from 0 contexts' in raw and 'FILE DESCRIPTORS: 3 open (3 inherited) at exit.'in raw
   assert all(f'{key} lost: 0 bytes in 0 blocks' in raw for key in ['definitely','indirectly','possibly'])
  if ok:
   assert len(v)>=9 and all(z[2]for z in v)and 'Traceback'not in raw
  else:
   assert mode=='instrumented' and len(v)==1 and v[0][3]=='TimeoutError' and v[0][1]>=2980 and 'handshake operation timed out' in raw and 'lua5.1: stdin:21: assertion failed!'in raw
  rows.append(dict(attempt=i,mode=mode,pool=data['label'],passed=ok,TLS_count=len(v),first_ms=v[0][1],max_ms=max(q[1] for q in v),total_seconds=data['elapsed'],time_utc=data['start'],server_limit_ms=3000,first_after_connect_error=v[0][3],log_sha256=sha(b),evidence_sha256=sha(a)))
 for pool in pools:
  for mode in ['direct','instrumented']:
   s=[r for r in rows if r['mode']==mode and r['pool']==pool]
   assert len(s)==(36 if mode=='direct'else 12)
   print(pool,mode,len(s),sum(not r['passed']for r in s),'timeouts',round(statistics.median(r['first_ms']for r in s),2),'median ms',max(r['max_ms']for r in s),'peak ms')
 table('local-tls-timing',rows)
 save('local-tls-control',dict(server='loopback relay',server_limit_ms=3000,client_limit_ms=10000,driver_sha256=sha(script),library_sha256=sha(source/'proxy_guard_native.so'),fixture_sha256=sha(source/'tests/net_loopback.py'),clock_controller_sha256=sha(w/'bin/tlsTime22.py'),batches=12,normal_runs=72,memcheck_runs=24,normal_failed=sum(r['mode']=='direct'and not r['passed'] for r in rows),instrumented_failed=sum(r['mode']=='instrumented'and not r['passed']for r in rows)))
if len(sys.argv)>2:sample(*sys.argv[1:])
elif '--execute'in sys.argv:execute();finish()
else:finish()
