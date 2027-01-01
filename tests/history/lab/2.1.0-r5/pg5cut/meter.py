if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
s=P('bench-original.c').read_text()
s=s.replace('#define N 16000', r'''
#include <sys/resource.h>
#include <sys/prctl.h>
#include <dirent.h>
/* Only the measuring process, only inside a disposable guest. */
struct pt { ns pre,end,wait,cpu; unsigned flags; int processor; char state; char loc[64]; };
static struct pt points[800];static int np;
static ns mark,not_yet,gone,raised,lowered;
static int tstat,tsched,twchan;
static int tf(int pid,const char *key) {
 char path[100]; snprintf(path,sizeof path,"/proc/%d/%s",pid,key);
 return open(path,O_RDONLY|O_CLOEXEC);
}
static int readpoint(int fd,char *buf,int cap) {
 int n=pread(fd,buf,cap-1,0);
 if(n<1){buf[0]=0;return 0;}buf[n]=0;return n;
}
static void point(void){
 if(np>=800||gone)return;
 struct pt *p=points+np++;char stat[1100],sched[160];
 p->pre=time_ns();int n=readpoint(tstat,stat,sizeof stat);p->end=time_ns();
 if(!n){gone=p->end;p->state='-';return;}
 char *r=strrchr(stat,')');OK(r && r[1]==' ');
 p->state=r[2];r+=4;
 for(int i=4;i<=39;i++){
  if(i==9)p->flags=strtoul(r,NULL,10);
  if(i==39){p->processor=atoi(r);break;}
  r=strchr(r,' ');OK(r!=NULL);r++;
 }
 if((p->flags&4U) || p->state=='Z' || p->state=='X'){if(!mark)mark=p->end;}
 else not_yet=p->pre;
 if(readpoint(tsched,sched,sizeof sched))sscanf(sched,"%lld %lld",&p->cpu,&p->wait);
 if(p->state!='R')readpoint(twchan,p->loc,sizeof p->loc);
}
static void level(int on) {
 struct sched_param sp={.sched_priority=on?1:0};
 OK(!sched_setscheduler(0,on?SCHED_RR:SCHED_OTHER,&sp));
 if(on)raised=time_ns();else lowered=time_ns();
}
static void emit(int pid) {
 char name[128];snprintf(name,sizeof name,"/mnt/out/obs-%d.tsv",pid);
 FILE *out=fopen(name,"wx");OK(out);
 fprintf(out,"start\tend\tstate\tflags\tprocessor\tcpu\twait\twchan\n");
 for(int i=0;i<np;i++){
  struct pt *p=points+i;
  fprintf(out,"%lld\t%lld\t%c\t%u\t%d\t%lld\t%lld\t%s\n",p->pre,p->end,p->state,p->flags,p->processor,p->cpu,p->wait,p->loc[0]?p->loc:"-");
 }
 OK(!fclose(out));
}
#define N 16000''')
s=s.replace('int nf=nl();',r'''
 struct rlimit lim={2,3};OK(!setrlimit(RLIMIT_CPU,&lim));
 OK(!prctl(PR_SET_TIMERSLACK,1000UL,0UL,0UL,0UL));
 tstat=tf(pid,"stat");tsched=tf(pid,"schedstat");twchan=tf(pid,"wchan");OK(tstat>=0);
 int nf=nl();''')
s=s.replace('if(!requested && t>=killat){',r'''if(!raised && t>=killat-10000000LL)level(1);
  if(raised&&!lowered&&t>=killat+140000000LL)level(0);
  if(!requested && t>=killat){''')
s=s.replace('for(int j=0;j<4;j++)burst(j);','for(int j=0;j<4;j++)burst(j);\n   if(raised&&!lowered)point();')
a=s.index('  if(!requested || (ended &&')
b=s.index(' printf("{\\"pid',a)
s=s[:a]+r'''  ns now=time_ns(),pause=next-now;
  if(pause<70000)pause=70000;
  if(pause>PERIOD)pause=PERIOD;
  struct timespec w={0,pause};nanosleep(&w,NULL);
 }
 if(!lowered)level(0);
 emit(pid);
 printf("{\"observer\":\"rr1\",\"mark_ns\":%lld,\"not_yet_ns\":%lld,\"gone_ns\":%lld,\"raised\":%lld,\"lowered\":%lld,",mark,not_yet,gone,raised,lowered);
'''+s[b:].replace('printf("{\\"pid','printf("\\"pid',1)
P('meter.c').write_text(s)

