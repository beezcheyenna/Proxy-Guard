if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os
n=P(os.environ['N'])
s=(n/'src/bench-close.c').read_text()
s=s.replace(',renew={.name={"br-lan"},.count=1,.seconds=6,.continuous=true}','')
s=s[:s.index('  if(kind==4||')]+"""  if(kind==2) {
   fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE);assert(fd>=0);
   struct sockaddr_nl a={.nl_family=AF_NETLINK};assert(!bind(fd,(void*)&a,sizeof a));
  } else assert(pg_nft_generation(&fd)>0 && fd>=0);
  if(kind!=7){permit(PG_HEALTH,&grant,&healthy);other_a=ev.a;other_b=ev.b;}
  if(kind==4)usleep(40000);
  if(kind>=5)usleep(120000);
  if(kind==6){permit(PG_HEALTH,&grant,&healthy);other_a=ev.a;other_b=ev.b;}
  origin=now();give(ready);
  if(kind==3){drop(healthy.fd);healthy.fd=-1;}
  else if(kind!=0){drop(fd);fd=-1;}
"""+s[s.index('  take(finish);'):]
s=s[:s.index(' int values[]=')]+""" int val=0;
 assert(20-syscall(SYS_getpriority,PRIO_PROCESS,0)==val&&syscall(SYS_sched_getscheduler,0)==SCHED_OTHER);
 for(int round=0;round<number;round++) {
   for(int idx=0;idx<8;idx++){
    kind=(idx*3+round+seed)%8;
"""+s[s.index('    other_a=other_b=close_a=close_b=0;'):]
s=s.replace('   }\n  }\n  fflush(stdout);','   }\n  fflush(stdout);')
assert 'setpriority(' not in s
P('code/offset.c').write_text(s)
s=(n/'vm/qa/bench.py').read_text()
s=s.replace("GROUP7='pgnice-close'","GROUP7='pg8offset'").replace(' c.info.update(jobs=',""" c.path.rename(Q.parent/'offsets/runs'/c.path.name);c.path=Q.parent/'offsets/runs'/c.path.name
 c.info.update(variant='common-revoke',jobs=""").replace("'src/bench-close'","'offsets/revoke'")
s='\n'.join(l for l in s.splitlines() if 'caps.txt' not in l)+'\n'
P('vm/offset/route.py').write_text(s)
