if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from shutil import copy2
f=P('comparison/meter2.c');s=f.read_text()
s=s[:s.index('static void level(')]+s[s.index('static void emit('):]
s=s.replace('level(1);','raised=t;').replace('level(0);','lowered=time_ns();').replace('raised','observing_since').replace('lowered','observing_until').replace('rr1','normal')
assert 'sched_setscheduler' not in s
f.write_text(s)
f=P('vm/matched/route.py');s=f.read_text().replace("CAP7='4'","CAP7='8'")
s=s.replace("build=Q/'prev' if side=='prev' else CAND", """rev=os.environ['CMPREV'];assert rev in ('5','6') and side=='candidate'
build=P(os.environ['R7'])/'candidate' if rev=='5' else CAND""")
s=s.replace("work=c.tmp/'kit';work.mkdir()", """c.info.update(variant='2.1.0-r'+rev,cores=3,cmp_rev=rev)
 c.path.rename(Q.parent/'comparison/runs'/c.path.name);c.path=Q.parent/'comparison/runs'/c.path.name
 work=c.tmp/'kit';work.mkdir()""").replace("'1' if side=='prev' else '5'","rev")
f.write_text(s);compile(s,str(f),'exec')
f=P('vm/matched/client/init.sh');f.write_text(f.read_text().replace('in 1|2|3|4|5)','in 1|2|3|4|5|6)'))
f=P('vm/matched/client/measure.py');s=f.read_text()
s=s.replace("jobs=([6,3]*7)[rep] if combo=='p2s' else 6","jobs=int(options[4])")
a=P('vm/link5/client/measure.py').read_text()
a=a[a.index('def clock_ns('):a.index('def main():')]
a=a.replace("O/'cpu-series.json'","O/('cpu-'+label+'.json')").replace('init=ticks()', '''init=ticks()
 def cpuinfo():
  return list(map(int,P('/proc/stat').read_text().splitlines()[0].split()[1:9]))
 def sched():
  results=[]
  for d in (wd/'task').iterdir():
   try:
    e=(d/'stat').read_text().rsplit(')',1)[1].split()
    results.append((int(d.name),int(e[16]),int(e[37]),int(e[38])))
   except OSError:pass
  return results
 tasks0=sched();load0=cpuinfo()''')
a=a.replace("last=ticks()", """last=ticks()
 load1=cpuinfo();tasks1=sched()
 delta=[b-a for a,b in zip(load0,load1)]
 busy=100*(1-(delta[3]+delta[4])/sum(delta))
 write('scheduler',label=label,process=w,first=tasks0,last=tasks1,busy=busy,delta=delta)
 assert tasks0 and tasks1 and all(z[1:] == (0,0,0) for z in tasks0+tasks1), (tasks0,tasks1)""")
a+=r"""
def compare_cpu():
 pid,mids,ids=describe()
 assert pid in ids and fast()['pid_watch']['cores']>0
 cpu_check(pid,'idle')
 assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
 start=time.monotonic()+1.5
 work="import sys,time;start=float(sys.argv[1]);time.sleep(max(0,start-time.monotonic()));n=0;a=time.monotonic()\nwhile time.monotonic()<start+42:\n n+=sum(range(15000))\nprint(a,time.monotonic(),time.process_time(),n>0)"
 procs=[sp.Popen([sys.executable,'-B','-c',work,str(start)],stdout=sp.PIPE,text=True) for n in range(6)]
 time.sleep(max(0,start+.8-time.monotonic()))
 try:
  cpu_check(pid,'loaded')
 finally:
  seen=[p.communicate(timeout=6)[0].strip() for p in procs]
  write('cpuload',jobs=len(procs),info=seen)
  assert all(p.returncode==0 for p in procs) and all('True' in item for item in seen)
 assert describe()[0]==pid
 time.sleep(3)
"""
s=s.replace('def main():',a+'\ndef main():').replace(' count=int(options[3])',""" assert options[4] in ('0','6')
 if options[5]=='power':compare_cpu()
 count=int(options[3])""")
f.write_text(s);compile(s,str(f),'exec')
