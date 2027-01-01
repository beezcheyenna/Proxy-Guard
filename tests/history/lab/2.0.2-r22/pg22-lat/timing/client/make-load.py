if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P("vm/load/client/measure.py")
code=P('vm/series/client/measure.py').read_text()
code=code.replace('  if trace:\n   rec=', '''  jobs=[0,3,6,0,6,3][rep]
  assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
  # Finite, CPU-only activity in a 3-vCPU disposable guest. No network, mounts or config.
  start=time.monotonic()+1.2
  work="import time,sys; start=float(sys.argv[1]); time.sleep(max(start-time.monotonic(),0)); a=time.monotonic(); n=0\\nwhile time.monotonic()<start+1.48:\\n n+=sum(range(15000))\\nprint(a,time.monotonic(),time.process_time(),n>0)"
  jobs_active=[sp.Popen([sys.executable,'-B','-c',work,str(start)],stdout=sp.PIPE,text=True) for u in range(jobs)]
  time.sleep(max(0,start+.18-time.monotonic()))
  assert procstat(pid)['pid']==pid
  if trace:
   rec=''')
code=code.replace("  print('after',","  print('after',")
code=code.replace("   notify('OK %s pid=", """   observed=[job.communicate(timeout=5)[0].strip() for job in jobs_active]
   write('cpu',trial=trial,jobs=jobs,start=start,info=observed)
   assert all(job.returncode==0 for job in jobs_active) and all('True' in result for result in observed)
   notify('OK %s pid=""")
code=code.replace("  one(rep,rep%3!=1, [0,0,60,0,180,320,0,410,600,0,111,0,270,475][rep])","  one(rep,True,0)")
compile(code,'load','exec')
p.write_text(code)
p=P('vm/load/route.py')
p.write_text(P('vm/series/route.py').read_text().replace('series/runs','load/runs'))
