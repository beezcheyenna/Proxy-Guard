if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P("vm/defaults/client/measure.py")
s=p.read_text()
code='''nice=-int(options[6])
assert nice in [0,-5,-10] and combo=='p2s' and scene=='tproxy'
def setwatch(tag):
 w=int(P('/var/run/proxy-guard/fast_watch.pid').read_text())
 wd=P('/proc')/str(w)
 assert w>5 and b'fast-watch.uc' in (wd/'cmdline').read_bytes()
 assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
 start=time.monotonic()
 while True:
  tids=list(sorted(int(t.name) for t in (wd/'task').iterdir()))
  states=[]
  for tid in [w]+[x for x in tids if x!=w]:
   try:
    st=wd/'task'/str(tid)/'stat'
    a=st.read_text().rsplit(')',1)[1].split()
    assert int(a[37])==int(a[38])==0
    if int(a[16])!=nice:os.setpriority(os.PRIO_PROCESS,tid,nice)
    z=st.read_text().rsplit(')',1)[1].split()
    assert z[19]==a[19] and int(z[16])==nice and int(z[37])==int(z[38])==0
    states.append([tid,int(a[16]),int(z[16]),int(z[37]),int(z[38])])
   except (FileNotFoundError,ProcessLookupError):continue
  if len(states)>=2 and len(states)==len(tids):break
  if time.monotonic()-start>2:raise AssertionError((w,states,tids))
  time.sleep(.008)
 write('priorities',phase=tag,main=w,nice=nice,states=states)
 return w
'''
s=s.replace('def fast():',code+'def fast():')
s=s.replace(" if options[5]=='power':compare_cpu()"," setwatch('startup')\n if options[5]=='power':compare_cpu()")
s=s.replace("  write('pretrial',trial=", "  assert setwatch(trial)==watcher\n  write('pretrial',trial=")
s=s.replace("z[1:] == (0,0,0)","z[1:] == (nice,0,0)")
p.write_text(s)
