if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
base=P("vm/life/client/measure.py").read_text()
prefix=base[:base.index('def main():')]
once=base[base.index(" plan=['core'] if side"):base.index('try:main()')]
once=once.replace(" trial=kind+('-'+str(i) if scene=='repeat' else '')"," trial=f'{rep:02d}-{kind}'")
once=once.replace("  with (O/(trial+'-stderr.txt')).open('w')as err:", """  delay=(109 if combo=='pwxr' else 234)+offset
  watcher=int(P('/var/run/proxy-guard/fast_watch.pid').read_text())
  assert pid in pids
  write('pretrial',trial=trial,core=core,managers=mids,pid=pid,bindings=pids,delay=delay,watcher=watcher,trace=trace)
  if trace:
   rec=(O/(trial+'-timeline.tsv')).open('w')
   tracer=sp.Popen(['/mnt/qa/guest/watch-time',str(watcher),str(pid),str(delay)],stdout=rec)
  with (O/(trial+'-stderr.txt')).open('w')as err:""")
once=once.replace("str([609,68,882,457][i] if scene=='repeat' else [109,234,435,609,747][['pw','p2','oc','nk','hp'].index(combo[:2])])","str(delay)")
once=once.replace("  time.sleep(.25)","""  if trace:
   tracecode=tracer.wait(timeout=4);rec.close()
   write('tracer',trial=trial,returncode=tracecode)
  time.sleep(.25)""")
once=once.replace("write('after',kind=kind","write('after',trial=trial,kind=kind")
once=once.replace("   print('PASS source", """   elapsed=(max(p['first_missing_tx'] for p in doc['paths'].values())-doc['exit_ns'])/1e6
   notify('OK %s pid=%d time=%.4fms flush=%.4fms trace=%d'%(trial,pid,elapsed,(doc['flush_ns']-doc['exit_ns'])/1e6,trace))
   print('PASS source""")
once=once.replace("  trial=f", "  trial=f")
series=prefix+"""
def notify(msg):
 print('LAT22 '+msg,flush=True)
 with open('/dev/console','w') as f:print('LAT22 '+msg,file=f,flush=True)
def one(rep,trace,offset):
 side=options[2]
 core,mids,pids=describe()
"""+once+"""
def main():
 assert scene in ['ss','tproxy'] and options[2]=='candidate'
 panel,app=begin()
 assert (scene,app) in [('ss','passwall'),('tproxy','passwall2')]
 bench_net()
 count=int(options[3])
 assert 1<=count<=14
 for rep in range(count):
  notify('round %d of %d'%(rep+1,count))
  if rep:
   run('/etc/init.d/'+app,'restart',t=150)
   time.sleep(4)
   s=wait_state('allowing',90)
   assert s.get('enforcement')=='allowing',s.get('reason')
   time.sleep(2)
  one(rep,rep%3!=1, [0,0,60,0,180,320,0,410,600,0,111,0,270,475][rep])
 notify('all passed')
try:main()
finally:diagnostics()
"""
compile(series,'series','exec')
P('vm/series/client/measure.py').write_text(series)
entry=P('vm/life/route.py').read_text().replace("Q.parent/'client/runs'","Q.parent/'series/runs'").replace("'measure.txt',640","'measure.txt',1340")
P('vm/series/route.py').write_text(entry)
