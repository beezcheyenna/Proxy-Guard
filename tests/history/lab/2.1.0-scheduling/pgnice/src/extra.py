if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os
t=P(os.environ['T'])
s=(t/'net/watch-net.c').read_text().replace('static void sample(int pid', P('src/check-wait.cpart').read_text()+'\nstatic void sample(int pid')
s=s.replace(' e->end=tick();nr++;',''' e->end=tick();nr++;
 static int snapshots=0;static ns last=0;
 if(e->state=='D' && e->call==SYS_sendto && snapshots<3 && e->start-last>7000000LL){
  last=e->start;snapshots++;blocked_tasks(last);
 }
''').replace(' usleep((delay+105)*1000);',''' char dest[130];snprintf(dest,sizeof dest,"/mnt/out/waiters-%d.tsv",target);
 notes=fopen(dest,"w");if(!notes)return 31;
 snapshot_sockets();
 ns left=due-75000000LL-tick();
 if(left>0)usleep(left/1000);''').replace(' closedir(dir);close(pf);',' closedir(dir);close(pf);fclose(notes);')
assert 'snapshot_sockets();'in s and 'blocked_tasks(last);'in s
P('src/watch-extra.c').write_text(s)
s=P('vm/defaults/client/measure.py').read_text().replace('  one(rep,True,0)','  one(rep,True,[0,25,50,100,0,-40,-80,-120,0,200,400,600][rep])')
P('vm/extra/client/measure.py').write_text(s)
s=P('src/renewals.c').read_text()
start=s.index('  if(!requested){\n   read_nl(nf);')
end=s.index('  if(!observing_since',start)
s=s[:start]+s[end:]
s=s.replace('killat=start+7000000000LL','killat=start+(delay+180)*1000000LL').replace('ns f=requested?read_nl(nf):0;','ns f=read_nl(nf);')
P('src/events.c').write_text(s)
