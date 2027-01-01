if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runner import *
from concurrent.futures import ThreadPoolExecutor
ready=threading.Barrier(2,timeout=175)
go=threading.Barrier(2,timeout=175)
stop=threading.Event()
guard=(Q/'host/exclusive').open('a')
fcntl.flock(guard,fcntl.LOCK_EX|fcntl.LOCK_NB)
def vmids():
 ids=[]
 for p in P('/proc').glob('[0-9]*/comm'):
  try:
   if p.read_text().strip().startswith(('qemu-system','qemu-kvm')):ids.append(int(p.parent.name))
  except OSError:pass
 return sorted(ids)
def sampler(name):
 def short(p,k=300):
  try:return P(p).read_text()[:k].strip()
  except OSError:return ''
 with (Q/'host'/(name+'.jsonl')).open('x',buffering=1)as f:
  while not stop.is_set():
   pids=vmids()
   cpus=[s for s in short('/proc/stat',5000).splitlines() if s.startswith('cpu')][:42]
   d={'wall':time.time(),'t':time.monotonic(),'qemu':pids,'cpu':cpus,'load':short('/proc/loadavg'),'psi':[short('/proc/pressure/'+x) for x in ('cpu','io','memory')],'memory':short('/proc/meminfo'),'free':shutil.disk_usage(Q).free,'threads':{}}
   for pid in pids:
    d['threads'][pid]=[[t.name,short(t/'comm'),short(t/'schedstat'),short(t/'stat')]for t in P('/proc',str(pid),'task').glob('[0-9]*')]
   print(json.dumps(d),file=f)
   stop.wait(1)
def one(name,lane,version,fixed):
 cpus='2-6' if lane=='A' else '10-14'
 pkg=next((Q/'kits').glob('*_'+version+'_*.ipk'))
 flags=['vless','tcp','native','ping','paired']+(['fixed']if fixed else [])
 obj=Case('is24','pwxr','house',*flags)
 obj.path=Q/'runs'/(name+'-'+lane)
 obj.info.update(lane=lane,cpus=cpus,profile=version,pkg=pkg.name,fixed=fixed,round=name)
 try:
  with obj as c:
   v=c.launch()
   log(name,lane,'installed',version)
   v.do('python3 -Bu /mnt/qa/guest/telemetry.py </dev/null >/mnt/out/telemetry.log 2>&1 & echo $! >/tmp/pair-observer; sleep 1; test -e /tmp/pair-tracing','recording.txt')
   try:
    ready.wait()
    cmd='python3 -Bu /mnt/qa/guest/suite.py is24 pwxr house '+' '.join(flags)+' >/mnt/out/run.log 2>&1; echo $? >/tmp/pair-rc'
    v.do('( '+cmd+' ) </dev/null >/mnt/out/dispatch.log 2>&1 & echo $! >/tmp/pair-job; sleep 1; kill -0 $(cat /tmp/pair-job)','start.txt')
    for phase,timeout in [('configured',330),('qualified',305),('complete',430)]:
     log(name,lane,'waiting',phase)
     limit=time.monotonic()+timeout
     while time.monotonic()<limit:
      r,s=v.command('if test -f /tmp/pair-rc; then echo DONE-$(cat /tmp/pair-rc); elif test -f /tmp/pair-'+phase+'; then echo READY; else echo WAIT; fi; tail -n 1 /mnt/out/run.log; wc -l /mnt/out/sent.jsonl /mnt/out/locks.jsonl /mnt/out/visits.jsonl 2>/dev/null')
      with (c.path/'progress.jsonl').open('a')as f:print(json.dumps([time.time(),phase,s]),file=f)
      line=s.splitlines()[0] if s else ''
      if line.startswith('DONE'):
       if phase!='complete' or not line.startswith('DONE-0'):raise RuntimeError(('guest exit',phase,s[:220]))
       break
      if line.startswith('READY'):break
      if ready.broken or go.broken:raise RuntimeError('other lane failed')
      time.sleep(4 if phase=='complete'else 1.5)
     else:raise TimeoutError(phase)
     if phase!='complete':
      if phase in ['configured','qualified']:
       v.do('cat /mnt/out/capture-start.jsonl; test -e /tmp/pair-capture-ready && test -s /mnt/out/lqa.pcap && test -s /mnt/out/wqa.pcap','capture-'+phase+'.txt')
      log(name,lane,'ready',phase);go.wait()
      v.do('touch /tmp/pair-'+phase+'-go',phase+'.txt')
      c.info[phase+'_released']=time.time();c.record()
    v.do('tail -n 16 /mnt/out/run.log','result.txt')
   finally:
    v.do('touch /tmp/pair-stop; for n in $(seq 1 18); do test -e /tmp/pair-closed && break; sleep 1; done; dmesg >/mnt/out/kernel-end.log; logread >/mnt/out/syslog-end.log; kill -0 $(cat /tmp/pair-logpid) && echo syslog-ok; df -h /mnt/out; tail -n 1 /mnt/out/trace.jsonl; cat /mnt/out/*capture.log; sync; test -e /tmp/pair-closed','traces.txt',45)
  if obj.info['result']!='executed':raise RuntimeError(obj.info['result'])
 except BaseException:
  ready.abort();go.abort();raise
def main():
 mode=sys.argv[1];name=sys.argv[2]
 assert re.fullmatch(r'[a-zA-Z0-9_-]+',name)
 choice={'1':[('1.0.2-1',False),('2.0.0-4',False)],'2':[('2.0.0-4',False),('1.0.2-1',False)],'3':[('2.0.0-4',True),('2.0.0-4',False)]}[mode]
 assert not vmids(),vmids()
 assert not any((Q/'runs'/(name+'-'+l)).exists() for l in 'AB')
 th=threading.Thread(target=sampler,args=(name,));th.start()
 try:
  with ThreadPoolExecutor(2)as pool:
   tasks=[pool.submit(one,name,lane,*spec)for lane,spec in zip('AB',choice)]
   for t in tasks:t.result()
 finally:stop.set();th.join()
 assert not vmids(),vmids()
 log('end',name)
if __name__=='__main__':main()
