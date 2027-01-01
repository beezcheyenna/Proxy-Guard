if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os
t=P(os.environ['T'])
src=P('src')
q=P('vm/renewals/client')
s=(t/'comparison/meter2.c').read_text()
s=s[:s.index('static ns read_nl(')]+(src/'notices.cpart').read_text()+s[s.index('int main('):]
s=s.replace('int nf=nl();ns start=time_ns(),killat=start+(delay+180)*1000000LL;',"""int nf=nl();int yes=1;OK(!setsockopt(nf,SOL_SOCKET,SO_TIMESTAMPNS,&yes,sizeof yes));
 ns start=time_ns(),killat=start+7000000000LL;""")
s=s.replace('  ns t=time_ns();\n  if(!observing_since','''  ns t=time_ns();
  if(!requested){
   read_nl(nf);
   if(renew_seen>=start+320000000LL){killat=t;}
   else OK(t<start+5800000000LL);
  }
  if(!observing_since''')
s=s.replace('ns f=read_nl(nf);','ns f=requested?read_nl(nf):0;').replace(' emit(pid);',' log_events(pid);\n emit(pid);')
assert 'renew_seen>=' in s and 'log_events(pid)' in s
(src/'renewals.c').write_text(s)
s=(t/'net/watch-net.c').read_text()
s=s.replace('4096','18000').replace('while(tick()<due+320000000LL)','while(tick()<due+6200000000LL && (!ready||tick()<ready+210000000LL))').replace('usleep(490);','usleep(850);')
(src/'longwatch.c').write_text(s)
s=P('vm/defaults/client/measure.py').read_text()
s=s.replace('start+1.48','start+7.55').replace('tracer.wait(timeout=4)','tracer.wait(timeout=8)').replace('job.communicate(timeout=5)','job.communicate(timeout=9)')
(q/'measure.py').write_text(s)

