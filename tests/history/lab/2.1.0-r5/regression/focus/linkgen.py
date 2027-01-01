if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os
from pathlib import Path as P
route=P('vm/link5/route.py')
s=P('vm/life/route.py').read_text().replace("Q.parent/'client/runs'","Q.parent/'focus/runs'").replace("build=Q/'prev' if side=='prev' else CAND","build=P(os.environ['R4'])/'candidate' if side=='prev' else CAND\nif side=='prev':VER='2.1.0-r4'").replace("write_text('1' if side","write_text('4' if side").replace(' c.path.rename(', " c.info['variant']=VER\n c.path.rename(")
route.write_text(s)
p=P('vm/link5/client/measure.py')
s=P('vm/life/client/measure.py').read_text()
s=s[:s.index('def main():')]+P('focus/link-part.py').read_text()
s=s.replace("any('iff:\\tnikki' in f.read_text() for f in P('/proc/%d/fdinfo'%pid).iterdir())","any(re.search(r'^iff:\\s+nikki$',f.read_text(),re.M) for f in P('/proc/%d/fdinfo'%pid).iterdir() if f.exists())")
p.write_text(s)
compile(s,str(p),'exec')
c=P('focus/bench-r4.c').read_text()
c=c.replace('#include <poll.h>','#include <poll.h>\n#include <sys/ioctl.h>\n#include <net/if.h>')
c=c.replace('ns maxgap=0,prev=0;','''ns maxgap=0,prev=0;
 int link=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
 struct ifreq req={.ifr_name="nikki"};
 OK(link>=0 && !ioctl(link,SIOCGIFFLAGS,&req) && (req.ifr_flags&IFF_UP));
 req.ifr_flags &= ~IFF_UP;''').replace('OK(!syscall(SYS_pidfd_send_signal,pf,SIGKILL,NULL,0))','OK(!ioctl(link,SIOCSIFFLAGS,&req))').replace('OK(ended>0 && flush>0)','OK(!ended && flush>0 && !poll(&p,1,0))').replace('kill_ns','down_ns').replace('signal_done_ns','ioctl_done_ns')
assert 'SIGKILL' not in c
P('focus/cut-link.c').write_text(c)
p=P('vm/life/update5.py')
s=P('vm/life/test.py').read_text().replace("prev=Q/'prev'","prev=P(os.environ['R4'])/'candidate'").replace("d4a0ee4f706b9a168220cfdb132f87c22aa2b760ec84695a085299f589a20fb9","6bc51a3e78aee04ed232134576f52bbbe9403d77144081c7a1d1b8b700637c06").replace("'pkg':'2.1.0-1'","'pkg':'2.1.0-4'").replace(" stage=c.ram/'kit';", " c.path.rename(Q.parent/'focus/runs'/c.path.name);c.path=Q.parent/'focus/runs'/c.path.name\n c.info['from']='2.1.0-r4';c.info['ipk']=record['sha256']\n stage=c.ram/'kit';")
assert "c.info['from']" in s
p.write_text(s)
