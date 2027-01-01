#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define OK(x) do { if(!(x)){perror(#x);fprintf(stderr,"at line %d\n",__LINE__);exit(1);} }while(0)
typedef long long ns;
static ns time_ns(void) {
 struct timespec t;OK(!clock_gettime(CLOCK_MONOTONIC,&t));
 return t.tv_sec*1000000000LL+t.tv_nsec;
}

#include <sys/resource.h>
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
}
#include <sys/prctl.h>
#include <dirent.h>
/* Only the measuring process, only inside a disposable guest. */
struct pt { ns pre,end,wait,cpu; unsigned flags,pending; int processor; char state; char loc[64]; };
static struct pt points[800];static int np;
static ns mark,not_yet,gone,observing_since,observing_until;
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
  if(i==31)p->pending=strtoul(r,NULL,10);
  if(i==9)p->flags=strtoul(r,NULL,10);
  if(i==39){p->processor=atoi(r);break;}
  r=strchr(r,' ');OK(r!=NULL);r++;
 }
 if((p->flags&4U) || p->state=='Z' || p->state=='X'){if(!mark)mark=p->end;}
 else not_yet=p->pre;
 if(readpoint(tsched,sched,sizeof sched))sscanf(sched,"%lld %lld",&p->cpu,&p->wait);
 if(p->state!='R')readpoint(twchan,p->loc,sizeof p->loc);
}
static void emit(int pid) {
 char name[128];snprintf(name,sizeof name,second?"/mnt/out/other-%d.tsv":"/mnt/out/obs-%d.tsv",pid);
 FILE *out=fopen(name,"wx");OK(out);
 fprintf(out,"start\tend\tstate\tflags\tprocessor\tcpu\twait\twchan\tpending\n");
 for(int i=0;i<np;i++){
  struct pt *p=points+i;
  fprintf(out,"%lld\t%lld\t%c\t%u\t%d\t%lld\t%lld\t%s\t%u\n",p->pre,p->end,p->state,p->flags,p->processor,p->cpu,p->wait,p->loc[0]?p->loc:"-",p->pending);
 }
 OK(!fclose(out));
}
#define N 16000
#define PERIOD 400000LL
static ns sent[4][N],sent_end[4][N],arrived[4][N];
static int seq[4],rcv[4],tx[4],rx[4],one=1;
static const char *tags[]={"tcp4","udp4","tcp6","udp6"};
static int net(int nsfd,int j,int port,int server) {
 OK(!setns(nsfd,CLONE_NEWNET));
 int fam=j>=2?AF_INET6:AF_INET;
 int f=socket(fam,j%2?SOCK_DGRAM:SOCK_STREAM,0);OK(f>=0);
 struct timeval tv={.tv_sec=2};setsockopt(f,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv)); setsockopt(f,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
 struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(port)};
 struct sockaddr_in6 b={.sin6_family=AF_INET6,.sin6_port=htons(port)};
 inet_pton(AF_INET,"10.98.0.2",&a.sin_addr);inet_pton(AF_INET6,"fd98::2",&b.sin6_addr);
 struct sockaddr *addr=j>=2?(void*)&b:(void*)&a; int len=j>=2?sizeof b:sizeof a;
 if(server) {
  OK(!setsockopt(f,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(int)));
  OK(bind(f,addr,len)==0);
  if(!(j%2)) OK(listen(f,1)==0);
 }else {
  struct sockaddr_in v4={.sin_family=AF_INET};
  struct sockaddr_in6 v6={.sin6_family=AF_INET6};
  inet_pton(AF_INET,"10.77.0.2",&v4.sin_addr);
  inet_pton(AF_INET6,"fd77:88::2",&v6.sin6_addr);
  OK(!bind(f,j>=2?(void*)&v6:(void*)&v4,len));
  if(!(j%2)) OK(!setsockopt(f,IPPROTO_TCP,TCP_NODELAY,&one,sizeof(int)));
  if(connect(f,addr,len)){fprintf(stderr,"connect failed %s port %d\n",tags[j],port);OK(0);}
 }
 return f;
}
static void burst(int j) {
 unsigned x=seq[j]+1;
 OK(x<N);sent[j][x]=time_ns();
 int n=send(tx[j],&x,sizeof x,MSG_NOSIGNAL|MSG_DONTWAIT);
 if(n!=sizeof x) {OK(n<0 && (errno==EAGAIN||errno==EWOULDBLOCK));return;}
 sent_end[j][x]=time_ns();seq[j]=x;
}
static void drain(int j) {
 for(;;) {
  unsigned x;int n=recv(rx[j],&x,4,MSG_DONTWAIT);
  if(n<0 && (errno==EAGAIN||errno==EWOULDBLOCK))return;
  if(!n)return;
  OK(n==4 && x>0 && x<=(unsigned)seq[j]);
  arrived[j][x]=time_ns();rcv[j]=x;
 }
}
static int nl(void){
 int f=socket(AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK,NETLINK_NETFILTER);OK(f>=0);
 struct sockaddr_nl a={.nl_family=AF_NETLINK,.nl_groups=1U<<(NFNLGRP_NFTABLES-1)};
 OK(!bind(f,(void*)&a,sizeof(a)));return f;
}
static ns read_nl(int fd){
 char buf[65536] __attribute__((aligned(8)));
 int n;
 ns seen=0;
 while((n=recv(fd,buf,sizeof buf,MSG_DONTWAIT))>0) {
  ns now=time_ns();
  for(struct nlmsghdr *h=(void*)buf;NLMSG_OK(h,n);h=NLMSG_NEXT(h,n)){
   if(NFNL_SUBSYS_ID(h->nlmsg_type)!=NFNL_SUBSYS_NFTABLES)continue;
   int op=NFNL_MSG_TYPE(h->nlmsg_type);
   if(op!=NFT_MSG_DELSETELEM && op!=NFT_MSG_NEWSETELEM)continue;
   if(!memmem(h,h->nlmsg_len,"proxy_guard",12)||!memmem(h,h->nlmsg_len,"service_ifaces",15))continue;
   seen=op==NFT_MSG_DELSETELEM?now:0;
  }
 }
 return seen;
}
int main(int argc,char **argv){
 OK(!access("/.proxy-guard-test-root",F_OK)&&!access("/etc/pgvm-fixture",F_OK));
 OK(argc==3);int pid=atoi(argv[1]),delay=atoi(argv[2]);OK(pid>10 && delay>=0 && delay<=1100);
 int pf=syscall(SYS_pidfd_open,pid,0);OK(pf>=0);
 int home=open("/proc/self/ns/net",O_RDONLY),lan=open("/var/run/netns/lablan",O_RDONLY),wan=open("/var/run/netns/labwan",O_RDONLY);
 struct share *sh=mmap(NULL,sizeof(*sh),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
 OK(sh!=MAP_FAILED);atomic_init(&sh->ready,0);atomic_init(&sh->begin,0);
 atomic_init(&sh->requested,0);atomic_init(&sh->done,0);
 pid_t peer=fork();OK(peer>=0);second=peer==0;
 if(second) {
   char name[120];snprintf(name,sizeof name,"/mnt/out/second-%d.json",pid);
   OK(freopen(name,"w",stdout)!=NULL);
 }
 OK(syscall(SYS_sched_getscheduler,0)==SCHED_OTHER);
 errno=0;OK(getpriority(PRIO_PROCESS,0)==0 && errno==0);
 int port=(second?29000:22000)+getpid()%6500;
 for(int j=0;j<4;j++){
   int s=net(wan,j,port+j,1);
   tx[j]=net(lan,j,port+j,0);
   rx[j]=(j%2)?s:accept(s,NULL,NULL);
   if(!(j%2))close(s);
   OK(rx[j]>=0);
 }
 OK(!setns(home,CLONE_NEWNET));
 
 struct rlimit lim={2,3};OK(!setrlimit(RLIMIT_CPU,&lim));
 OK(!prctl(PR_SET_TIMERSLACK,1000UL,0UL,0UL,0UL));
 tstat=tf(pid,"stat");tsched=tf(pid,"schedstat");twchan=tf(pid,"wchan");OK(tstat>=0);
 infofd=tf(getpid(),"schedstat");OK(infofd>=0);
 int nf=nl();
 ns limit=time_ns()+2000000000LL;
 if(second) {
   sh->ready=1;
   while(!sh->begin){OK(time_ns()<limit);usleep(80);}
 }else{
   while(!sh->ready){OK(time_ns()<limit);usleep(80);}
   sh->begin=time_ns()+1000000LL;
 }
 ns start=sh->begin,killat=start+(delay+180)*1000000LL;
 ns next=start+(second?200000LL:0),ended=0,requested=0,lower=0,signal_done=0,flush=0,stop=0;
 struct pollfd p={.fd=pf,.events=POLLIN};
 ns maxgap=0,prev=0;
 for(;;){
  ns t=time_ns();
  if(!observing_since && t>=killat-10000000LL)observing_since=t;
  if(observing_since&&!observing_until&&t>=killat+140000000LL)observing_until=time_ns();
  if(second && !requested && sh->requested){
   requested=sh->requested;lower=requested;
  }
  if(!second && !requested && t>=killat){
   for(int j=0;j<4;j++){if(rcv[j]<35)fprintf(stderr,"no path %s %d/%d\n",tags[j],rcv[j],seq[j]);OK(rcv[j]>=35 && seq[j]-rcv[j]<16);}
   OK(!poll(&p,1,0));read_nl(nf);
   bracket_start=time_ns();struct accounting a=account();
   call_before=time_ns();charged_start=charged();requested=time_ns();
   sh->requested=requested;
   long res=syscall(SYS_pidfd_send_signal,pf,SIGKILL,NULL,0);
   signal_done=time_ns();charged_end=charged();sh->done=signal_done;
   call_after=time_ns();OK(!res);
   struct accounting b=account();bracket_end=time_ns();charged_last=charged();
   sched_delta=b.cpu-a.cpu;wait_delta=b.wait-a.wait;count_delta=b.switches-a.switches;
   voluntary=b.usage.ru_nvcsw-a.usage.ru_nvcsw;forced=b.usage.ru_nivcsw-a.usage.ru_nivcsw;
   lower=requested;
   // Bound exit between the last unready check and the first ready one.
   // Continue the 4 flows during process teardown.
  }
  if(requested && !ended) {
   ns before=time_ns();
   int n=poll(&p,1,0);OK(n>=0);
   if(n && (p.revents&(POLLIN|POLLHUP)))ended=time_ns();
   else lower=before;
  }
  if(t>=next){
   if(prev && requested && (!flush||t<=flush)) {ns d=t-prev;if(d>maxgap)maxgap=d;}
   prev=t;
   for(int j=0;j<4;j++)burst(j);
   if(observing_since&&!observing_until)point();
   next=t+PERIOD;
  }
  for(int j=0;j<4;j++)drain(j);
  ns f=read_nl(nf);
  if(second && !requested && sh->requested){requested=sh->requested;lower=requested;}
  if(f && requested && !flush){flush=f;stop=f+180000000LL;}
  if((stop && ended && t>=stop && sh->done) || t>killat+3600000000LL)break;
  ns now=time_ns(),pause=next-now;
  if(pause<70000)pause=70000;
  if(pause>PERIOD)pause=PERIOD;
  struct timespec w={0,pause};nanosleep(&w,NULL);
 }
 if(!observing_until)observing_until=time_ns();
 if(second)signal_done=sh->done;
 OK(requested && signal_done && flush && ended);
 if(!second){
   int status;OK(waitpid(peer,&status,0)==peer && WIFEXITED(status) && WEXITSTATUS(status)==0);
 }
 emit(pid);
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
 OK(!fclose(fp));
 printf("{\"stream\":%d,\"sender_pid\":%d,\"sched\":%ld,\"nice\":%d,\"call_before\":%lld,\"call_after\":%lld,\"cpu_cost\":%lld,\"cpu_total\":%lld,\"sched_cost\":%lld,\"sched_wait\":%lld,\"sched_switches\":%lld,\"bracket_start\":%lld,\"bracket_end\":%lld,\"voluntary\":%ld,\"forced\":%ld,",second,getpid(),(long)syscall(SYS_sched_getscheduler,0),getpriority(PRIO_PROCESS,0),call_before,call_after,charged_end-charged_start,charged_last-charged_start,sched_delta,wait_delta,count_delta,bracket_start,bracket_end,voluntary,forced);
 printf("\"observer\":\"normal\",\"mark_ns\":%lld,\"not_yet_ns\":%lld,\"gone_ns\":%lld,\"observing_since\":%lld,\"observing_until\":%lld,",mark,not_yet,gone,observing_since,observing_until);
 printf("\"pid\":%d,\"kill_ns\":%lld,\"signal_done_ns\":%lld,\"last_live_ns\":%lld,\"exit_ns\":%lld,\"flush_ns\":%lld,\"maxgap_ns\":%lld,\"paths\":{",pid,requested,signal_done,lower,ended,flush,maxgap);
 for(int j=0;j<4;j++){
   int last=rcv[j];int lost=0;
   for(int i=1;i<=last;i++)if(!arrived[j][i])lost++;
   OK(last>=35 && last<seq[j] && lost==0 && seq[j]-last>12 && sent[j][seq[j]]>flush+130000000);
   printf("%s\"%s\":{\"sent\":%d,\"last\":%d,\"holes\":%d,\"last_tx\":%lld,\"last_rx\":%lld,\"first_missing_tx\":%lld,\"last_end\":%lld,\"first_missing_end\":%lld,\"end_tx\":%lld}",j?",":"",tags[j],seq[j],last,lost,sent[j][last],arrived[j][last],sent[j][last+1],sent_end[j][last],sent_end[j][last+1],sent[j][seq[j]]);
 }
 printf("}}\n");fflush(stdout);OK(ended>0 && flush>0);
 return 0;
}

