if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os
from pathlib import Path as P
helper="""
def observe_bench(args,label,**kw):
 assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
 assert args[0]=='/mnt/qa/guest/bench'
 target=int(args[1]);assert target>10
 with (O/(label+'-stack.txt')).open('wb') as st:
  sampler=sp.Popen(['/mnt/qa/guest/exit-sample',str(target),str(args[2])],stdout=sp.PIPE,stderr=st)
  assert sampler.stdout.readline().strip()==b'READY'
  out=sp.run(args,**kw)
  txt=sampler.communicate(timeout=6)[0]
  (O/(label+'-exit.txt')).write_bytes(txt)
  assert sampler.returncode==0 and out.returncode==0,(sampler.returncode,out.returncode,out.stderr[-240:])
  doc=json.loads(out.stdout)
  assert doc['pid']==target and doc['exit_ns']>doc['kill_ns'] and doc['flush_ns']>0
  assert len(doc['paths'])==4 and all(v['sent']-v['last']>12 and v['end_tx']>doc['flush_ns']+130000000 and v['last_tx']<v['first_missing_tx'] for v in doc['paths'].values())
  (O/(label+'-measure.json')).write_text(out.stdout)
  note='EXITCHECK %s %s %d %.4f %.4f'%(scene,label,target,(doc['exit_ns']-doc['kill_ns'])/1e6,(max(v['first_missing_tx']for v in doc['paths'].values())-doc['exit_ns'])/1e6)
  print(note,flush=True)
  with open('/dev/console','w') as f:print(note,file=f,flush=True)
  return out
"""
for variant in ('life','load'):
 src=P('vm')/variant/'client/measure.py'
 s=(P(os.environ['R4'])/src).read_text()
 s=s.replace('def fast():',helper+'\ndef fast():')
 if variant=='life':
  i=s.index('def main():')
  j=s.index(' core,mids,pids=describe()',i)
  s=s[:i]+"""def one(rep):
 side=options[2]
"""+s[j:]
  s=s.replace("return file_update(core,pids)","return file_update(core,pids,rep)").replace("def file_update(core,targets):","def file_update(core,targets,rep):")
  s=s.replace("out=sp.run(['/mnt/qa/guest/bench',str(core),'260'],","out=observe_bench(['/mnt/qa/guest/bench',str(core),'260'],f'{rep:02d}-core',")
  s=s.replace("if out.stdout:(O/'core-measure.json').write_text(out.stdout)","if out.stdout: assert (O/f'{rep:02d}-core-measure.json').read_text()==out.stdout")
  s=s.replace("trial=kind+('-'+str(i) if scene=='repeat' else '')","trial=f'{rep:02d}-{kind}'")
  s=s.replace('out=timed([','out=observe_bench([').replace("index(combo[:2])])],capture_output=True","index(combo[:2])])],trial,capture_output=True")
  s=s.replace('try:main()',"""def main():
 panel,app=begin()
 bench_net()
 assert (app,scene) in [('nikki','tun'),('nikki','tproxy'),('passwall','update'),('passwall','plain')]
 count=int(options[3]);assert 1<=count<=8
 for rep in range(count):
  if rep:
   run('/etc/init.d/'+app,'restart',t=120)
   time.sleep(5)
   ready=wait_state('allowing',88);assert ready.get('enforcement')=='allowing'
   time.sleep(2)
  one(rep)
try:main()""")
 else:
  s=s.replace("out=timed(['/mnt/qa/guest/bench',str(pid),str(delay)],capture_output=True","out=observe_bench(['/mnt/qa/guest/bench',str(pid),str(delay)],trial,capture_output=True")
  s=s.replace("jobs=[0,3,6,0,6,3][rep]","jobs=[6,3,0,6,3,0][rep]")
 compile(s,str(src),'exec')
 src.write_text(s)
