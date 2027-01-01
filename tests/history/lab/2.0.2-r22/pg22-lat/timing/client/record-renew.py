if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
s=P('client/watch-time.c').read_text()
b=P('client/bench.c').read_text()
nl=b[b.index('static int nl('):b.index('int main(')]
nl=nl.replace('ns now=time_ns();','ns now_ns=now();').replace('seen=op==NFT_MSG_DELSETELEM?now:0;','if (batch_count<100) batches[batch_count++]=(struct event){now_ns,op==NFT_MSG_DELSETELEM?0:1,h->nlmsg_seq};')
nl='''#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#define OK(x) do{if(!(x))return -1;}while(0)
struct event {ns at;int add;unsigned sequence;};
static int batch_count;
static struct event batches[100];
'''+nl
s=s.replace('struct sample {',nl+'struct sample {').replace(' ns t0=now(),pidread=0;', ' int sn=nl();if(sn<0)return 17;\n ns t0=now(),pidread=0;').replace('usleep((delay+147)*1000);','usleep((delay+68)*1000);').replace('   DIR *dir=opendir(base);','   read_nl(sn);\n   DIR *dir=opendir(base);')
s=s.replace(' return !used;', ''' for(int i=0;i<batch_count;i++)fprintf(stderr,"%lld %s %u\\n",batches[i].at,batches[i].add?"add":"del",batches[i].sequence);
 return !used;''')
P('client/observe-renew.c').write_text(s)
p=P('vm/renew/client/measure.py')
c=P('vm/series/client/measure.py').read_text()
c=c.replace("   tracer=sp.Popen", "   changes=(O/(trial+'-updates.tsv')).open('w')\n   tracer=sp.Popen").replace('stdout=rec)','stdout=rec,stderr=changes)').replace('rec.close()','rec.close();changes.close()')
c=c.replace('one(rep,rep%3!=1, [0,0,60,0,180,320,0,410,600,0,111,0,270,475][rep])','one(rep,True,[600,320,600,180,600,410,600,0][rep])')
compile(c,'renew','exec');p.write_text(c)
P('vm/renew/route.py').write_text(P('vm/series/route.py').read_text().replace('series/runs','renew/runs'))
P('renew.sh').write_text(P('series.sh').read_text().replace('vm/series/','vm/renew/').replace('series/logs','renew/logs'))
