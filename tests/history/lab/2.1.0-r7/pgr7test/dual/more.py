if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil,subprocess as sp
def once(s,a,b):
 assert s.count(a)==1,(a,s.count(a))
 return s.replace(a,b)
d=P('dual')
s=(d/'meter3.c').read_text()
s=once(s,' emit(pid);',r''' emit(pid);
 /* Defer all trace output until the measurement and post-drop checks have ended. */
 char stream[128];snprintf(stream,sizeof stream,"/mnt/out/flow-%d-%d.tsv",pid,second);
 FILE *fp=fopen(stream,"wx");OK(fp);
 fprintf(fp,"path\tsequence\tbefore\tafter\treceive\n");
 for(int j=0;j<4;j++){
   for(int i=1;i<=seq[j];i++){
     if(sent_end[j][i]<requested-80000000LL||sent[j][i]>requested+240000000LL)continue;
     fprintf(fp,"%s\t%d\t%lld\t%lld\t%lld\n",tags[j],i,sent[j][i]-requested,sent_end[j][i]-requested,arrived[j][i] ? arrived[j][i]-requested:-1LL);
   }
 }
 OK(!fclose(fp));''')
(d/'meter4.c').write_text(s)
(d/'build4.sh').write_text((d/'compile.sh').read_text().replace('meter3','meter4'))
sp.run(['bash','build4.sh'],cwd=d,check=True)
for src,dst in [('dualload','diagload'),('duallock','diaglock'),('duallock','diagstress')]:
 g=P('vm',dst);shutil.copytree(P('vm',src),g)
 shutil.copy2(d/'meter4',g/'client'/'bench')
 if dst!='diagstress':continue
 p=g/'client/measure.py';s=p.read_text()
 key="  if trace:\n   rec=(O/(trial+'-timeline.tsv')).open('w')"
 add=r'''  assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
  jobs=6
  start=time.monotonic()+1.2
  work="import time,sys; start=float(sys.argv[1]); time.sleep(max(start-time.monotonic(),0)); a=time.monotonic(); n=0\nwhile time.monotonic()<start+1.8:\n n+=sum(range(15000))\nprint(a,time.monotonic(),time.process_time(),n>0)"
  busy_jobs=[sp.Popen([sys.executable,'-B','-c',work,str(start)],stdout=sp.PIPE,text=True) for _ in range(jobs)]
  time.sleep(max(0,start+.18-time.monotonic()))
  assert procstat(pid)['pid']==pid
'''
 s=once(s,key,add+key)
 key="  time.sleep(.25)\n  post=fast()"
 s=once(s,key,"""  measured=[p.communicate(timeout=5)[0].strip()for p in busy_jobs]
  write('cpu',trial=trial,jobs=jobs,start=start,info=measured)
  assert all(p.returncode==0 for p in busy_jobs)
"""+key)
 compile(s,str(p),'exec');p.write_text(s)
