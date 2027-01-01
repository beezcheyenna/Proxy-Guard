if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
p=P('comparison/meter2.c');s=p.read_text()
def patch(a,b):
 global s
 assert s.count(a)==1,(a,s.count(a))
 s=s.replace(a,b)
patch('#include <sys/resource.h>',r'''#include <sys/resource.h>
#include <stdatomic.h>
#include <sys/mman.h>
struct share { _Atomic long long begin,requested,done; _Atomic int ready; };
_Static_assert(ATOMIC_LLONG_LOCK_FREE==2,"need lock free process-shared timestamps");
static ns charged(void){
 struct timespec t;OK(!clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t));
 return t.tv_sec*1000000000LL+t.tv_nsec;
}
static int second;
static ns call_before,call_after,charged_start,charged_end,charged_last;
static ns sched_delta,wait_delta,count_delta,bracket_start,bracket_end;
static long voluntary,forced;
static int infofd;
struct accounting {ns cpu,wait,switches;struct rusage usage;};
static struct accounting account(void) {
 struct accounting a={0};char buf[192];
 int n=pread(infofd,buf,sizeof buf-1,0);OK(n>0);buf[n]=0;
 OK(sscanf(buf,"%lld %lld %lld",&a.cpu,&a.wait,&a.switches)==3);
 OK(!getrusage(RUSAGE_THREAD,&a.usage));return a;
}''')
patch('"/mnt/out/obs-%d.tsv",pid','second?"/mnt/out/other-%d.tsv":"/mnt/out/obs-%d.tsv",pid')
patch('static ns sent[4][N],arrived[4][N];','static ns sent[4][N],sent_end[4][N],arrived[4][N];')
patch(' seq[j]=x;', ' sent_end[j][x]=time_ns();seq[j]=x;')
patch(' int port=22000+getpid()%6500;',r''' struct share *sh=mmap(NULL,sizeof(*sh),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
 OK(sh!=MAP_FAILED);atomic_init(&sh->ready,0);atomic_init(&sh->begin,0);
 atomic_init(&sh->requested,0);atomic_init(&sh->done,0);
 pid_t peer=fork();OK(peer>=0);second=peer==0;
 if(second) {
   char name[120];snprintf(name,sizeof name,"/mnt/out/second-%d.json",pid);
   OK(freopen(name,"w",stdout)!=NULL);
 }
 OK(sched_getscheduler(0)==SCHED_OTHER);
 errno=0;OK(getpriority(PRIO_PROCESS,0)==0 && errno==0);
 int port=(second?29000:22000)+getpid()%6500;''')
patch(' int nf=nl();ns start=time_ns(),killat=start+(delay+180)*1000000LL;',r''' infofd=tf(getpid(),"schedstat");OK(infofd>=0);
 int nf=nl();
 ns limit=time_ns()+2000000000LL;
 if(second) {
   sh->ready=1;
   while(!sh->begin){OK(time_ns()<limit);usleep(80);}
 }else{
   while(!sh->ready){OK(time_ns()<limit);usleep(80);}
   sh->begin=time_ns()+1000000LL;
 }
 ns start=sh->begin,killat=start+(delay+180)*1000000LL;''')
patch(' ns next=start,ended=0,requested=0,lower=0,signal_done=0,flush=0,stop=0;',' ns next=start+(second?200000LL:0),ended=0,requested=0,lower=0,signal_done=0,flush=0,stop=0;')
patch('  if(!requested && t>=killat){',r'''  if(second && !requested && sh->requested){
   requested=sh->requested;lower=requested;
  }
  if(!second && !requested && t>=killat){''')
patch('   requested=time_ns();OK(!syscall(SYS_pidfd_send_signal,pf,SIGKILL,NULL,0));signal_done=time_ns();',r'''   bracket_start=time_ns();struct accounting a=account();
   call_before=time_ns();charged_start=charged();requested=time_ns();
   sh->requested=requested;
   long res=syscall(SYS_pidfd_send_signal,pf,SIGKILL,NULL,0);
   signal_done=time_ns();charged_end=charged();sh->done=signal_done;
   call_after=time_ns();OK(!res);
   struct accounting b=account();bracket_end=time_ns();charged_last=charged();
   sched_delta=b.cpu-a.cpu;wait_delta=b.wait-a.wait;count_delta=b.switches-a.switches;
   voluntary=b.usage.ru_nvcsw-a.usage.ru_nvcsw;forced=b.usage.ru_nivcsw-a.usage.ru_nivcsw;''')
patch('   if(n && (p.revents&(POLLIN|POLLHUP)))ended=time_ns();','   if(n && (p.revents&(POLLIN|POLLHUP)))ended=time_ns();')
patch('  if((stop && ended && t>=stop) || t>killat+3600000000LL)break;',r'''  if((stop && ended && t>=stop && sh->done) || t>killat+3600000000LL)break;''')
patch(' emit(pid);',r''' if(second)signal_done=sh->done;
 OK(requested && signal_done && flush && ended);
 if(!second){
   int status;OK(waitpid(peer,&status,0)==peer && WIFEXITED(status) && WEXITSTATUS(status)==0);
 }
 emit(pid);''')
patch(r' printf("{\"observer\":\"normal\",',r''' printf("{\"stream\":%d,\"sender_pid\":%d,\"sched\":%d,\"nice\":%d,\"call_before\":%lld,\"call_after\":%lld,\"cpu_cost\":%lld,\"cpu_total\":%lld,\"sched_cost\":%lld,\"sched_wait\":%lld,\"sched_switches\":%lld,\"bracket_start\":%lld,\"bracket_end\":%lld,\"voluntary\":%ld,\"forced\":%ld,",second,getpid(),sched_getscheduler(0),getpriority(PRIO_PROCESS,0),call_before,call_after,charged_end-charged_start,charged_last-charged_start,sched_delta,wait_delta,count_delta,bracket_start,bracket_end,voluntary,forced);
 printf("\"observer\":\"normal\",''')
patch(r'\"end_tx\":%lld}', r'\"last_end\":%lld,\"first_missing_end\":%lld,\"end_tx\":%lld}')
patch('sent[j][last+1],sent[j][seq[j]]','sent[j][last+1],sent_end[j][last],sent_end[j][last+1],sent[j][seq[j]]')
patch('   printf("%s\\"%s\\":{\\"sent\\":',r'''   OK(last>=35 && last<seq[j] && lost==0 && seq[j]-last>12 && sent[j][seq[j]]>flush+130000000);
   printf("%s\"%s\":{\"sent\":''')
patch('  ns f=read_nl(nf);','  ns f=read_nl(nf);\n  if(second && !requested && sh->requested){requested=sh->requested;lower=requested;}')
P('dual/meter3.c').write_text(s)
