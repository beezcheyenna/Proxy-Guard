if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,subprocess as sp,time,base64,shlex,json,concurrent.futures
from pathlib import Path as P
w=P.cwd();o=P(os.environ['out'])
assert w==P(os.environ['W']) and o==w/'artifacts/v14' and w.name=='clean17'
if len(sys.argv)>2:
 import traceflush1 as experiment
 fw,setting,i=sys.argv[1:]
 assert fw in ('ow24','ow25') and setting in ('control','track')and os.environ['PG_LAB_CAPACITY']==setting
 origin=experiment.step
 src=w/'bin/independentClock23.py'
 def step(g,name,cmd,limit=550):
  if name=='test':
   g.rec.update(clock_probe_sha256=experiment.sha(src),clock_variant=setting,clock_round=int(i),dedicated_driver=experiment.sha(P(__file__)))
   data=base64.b64encode(src.read_bytes()).decode()
   origin(g,'independent-clock','echo '+data+'|base64 -d >/tmp/observer.py;echo "'+experiment.sha(src)+'  /tmp/observer.py"|sha256sum -c -')
   cmd='python3 -Bu /tmp/observer.py >/tmp/obs-log 2>&1 & obs_pid=$!; ( '+cmd+' ); rc=$?; kill "$obs_pid"; wait "$obs_pid" || :;exit "$rc"'
  return origin(g,name,cmd,limit)
 experiment.step=step
 g=experiment.execute(fw,'schedule_traffic','pwx')
 assert g.rec['powered_off']and g.rec['stopped']and not g.rec['status']and not any(g.rec.get(k)for k in ('export_error','capture_error'))
 assert (g.ev/'evidence/traffic-comparison.json').is_file()
 sys.exit(0 if g.rec['ok']else 1)
else:
 first=int(sys.argv[1]);assert first in (1,3,5)
 folder=o/'measured-clocks';folder.mkdir(exist_ok=True)
 def run(q):
  fw,setting,i=q
  log=folder/(fw+'-'+setting+'-'+str(i)+'.log')
  env=dict(os.environ,PG_LAB_CAPACITY=setting,PG_LAB_ENDPOINT='sing-box',PG_WIRE_TRANSPORT='socks',PG_CAPTURE_UDP='1',PG_PACE='1')
  with log.open('xb')as f:
   result=sp.run([sys.executable,'-Bu',__file__,fw,setting,str(i)],env=env,stdout=f,stderr=sp.STDOUT)
  print(time.strftime('%T'),fw,setting,i,result.returncode,flush=True)
  return result.returncode
 allrc=[]
 for i in [first,first+1]:
  fw='ow25'if first!=3 else 'ow24'
  with concurrent.futures.ThreadPoolExecutor(2)as pool:
   allrc.extend(pool.map(run,[(fw,s,i)for s in (['track','control'] if i%2 else ['control','track'])]))
 print('results',allrc)
 sys.exit(int(any(allrc)))
