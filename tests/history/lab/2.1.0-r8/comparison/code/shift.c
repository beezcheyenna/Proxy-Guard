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
 char name[128];snprintf(name,sizeof name,"/mnt/out/obs-%d.tsv",pid);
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
static ns sent[4][N],arrived[4][N];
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
 seq[j]=x;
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
#include <pthread.h>
#include "peer-permit.c"
static int pgo[2],pdone[2],pfinal[2],pstage[2],mode;
static ns prepstart,prepend,closebegin,closeend;
static pthread_t worker_thread;
static ns cost,runwait;
static ns cpu_now(void) {
 struct timespec a; OK(!clock_gettime(CLOCK_THREAD_CPUTIME_ID,&a));
 return (ns)a.tv_sec*1000000000LL+a.tv_nsec;
}
static ns queued(void){
 FILE *f=fopen("/proc/thread-self/schedstat","r");OK(f);ns spent=0,q=0;
 OK(fscanf(f,"%lld %lld",&spent,&q)==2);OK(!fclose(f));return q;
}
static void hand(int *p){OK(write(p[1],"z",1)==1);}
static void hold(int *p){char x;OK(read(p[0],&x,1)==1);}
static void *other_table(void *arg){
 (void)arg;
 struct pg_permit rule={.name={"test0"},.count=1,.seconds=15};
 struct pg_writer wr={.fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_NETFILTER)};
 int query=-1;
 OK(wr.fd>=0&&pg_tick_permit(PG_HEALTH,&rule,&wr));
 OK(pg_nft_generation(&query)>0&&query>=0);
 ns wait0=queued();hand(pstage);
 hold(pgo);prepstart=time_ns();
 OK(pg_tick_permit(PG_HEALTH,&rule,&wr));
 prepend=time_ns();hand(pdone);
 if(mode<2)usleep(120000);
 {
  int *f=(mode%2==0)?&wr.fd:&query;
  ns cpu0=cpu_now();
  closebegin=time_ns();OK(!close(*f));closeend=time_ns();*f=-1;
  cost=cpu_now()-cpu0;runwait=queued()-wait0;
 }
 hold(pfinal);
 if(query>=0)close(query);
 if(wr.fd>=0)close(wr.fd);
 return NULL;
}
static void begin_scenario(void){
 OK(!access("/etc/pgvm-fixture",F_OK)&&!access("/.proxy-guard-test-root",F_OK));
 const char *s=getenv("QA_COLLISION");OK(s&&strlen(s)==1);mode=atoi(s);OK(mode>=0&&mode<=3);
 OK(!pipe(pgo)&&!pipe(pdone)&&!pipe(pfinal)&&!pipe(pstage));
 OK(!pthread_create(&worker_thread,NULL,other_table,NULL));hold(pstage);
}
static void collect_scenario(int pid){
 hand(pfinal);OK(!pthread_join(worker_thread,NULL));
 char fn[96];snprintf(fn,sizeof fn,"/mnt/out/peer-%d.tsv",pid);FILE *f=fopen(fn,"w");OK(f);
 fprintf(f,"mode write_start write_end close_start close_end close_cpu wake_wait\n%d %lld %lld %lld %lld %lld %lld\n",mode,prepstart,prepend,closebegin,closeend,cost,runwait);fclose(f);
}


int main(int argc,char **argv){
 OK(!access("/.proxy-guard-test-root",F_OK)&&!access("/etc/pgvm-fixture",F_OK));
 OK(argc==3);int pid=atoi(argv[1]),delay=atoi(argv[2]);OK(pid>10 && delay>=0 && delay<=1100);
 int pf=syscall(SYS_pidfd_open,pid,0);OK(pf>=0);
 int home=open("/proc/self/ns/net",O_RDONLY),lan=open("/var/run/netns/lablan",O_RDONLY),wan=open("/var/run/netns/labwan",O_RDONLY);
 int port=22000+getpid()%6500;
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
 begin_scenario();
 int nf=nl();ns start=time_ns(),killat=start+(delay+180)*1000000LL;
 ns next=start,ended=0,requested=0,lower=0,signal_done=0,flush=0,stop=0;
 struct pollfd p={.fd=pf,.events=POLLIN};
 ns maxgap=0,prev=0;
 for(;;){
  ns t=time_ns();
  if(!observing_since && t>=killat-10000000LL)observing_since=t;
  if(observing_since&&!observing_until&&t>=killat+140000000LL)observing_until=time_ns();
  if(!requested && t>=killat){
   for(int j=0;j<4;j++){if(rcv[j]<35)fprintf(stderr,"no path %s %d/%d\n",tags[j],rcv[j],seq[j]);OK(rcv[j]>=35 && seq[j]-rcv[j]<16);}
   OK(!poll(&p,1,0));read_nl(nf);
   hand(pgo);hold(pdone);
   requested=time_ns();OK(!syscall(SYS_pidfd_send_signal,pf,SIGKILL,NULL,0));signal_done=time_ns();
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
  if(f && requested && !flush){flush=f;stop=f+180000000LL;}
  if((stop && ended && t>=stop) || t>killat+3600000000LL)break;
  ns now=time_ns(),pause=next-now;
  if(pause<70000)pause=70000;
  if(pause>PERIOD)pause=PERIOD;
  struct timespec w={0,pause};nanosleep(&w,NULL);
 }
 if(!observing_until)observing_until=time_ns();
 collect_scenario(pid);
 emit(pid);
 printf("{\"observer\":\"normal\",\"mark_ns\":%lld,\"not_yet_ns\":%lld,\"gone_ns\":%lld,\"observing_since\":%lld,\"observing_until\":%lld,",mark,not_yet,gone,observing_since,observing_until);
 printf("\"pid\":%d,\"kill_ns\":%lld,\"signal_done_ns\":%lld,\"last_live_ns\":%lld,\"exit_ns\":%lld,\"flush_ns\":%lld,\"maxgap_ns\":%lld,\"paths\":{",pid,requested,signal_done,lower,ended,flush,maxgap);
 for(int j=0;j<4;j++){
   int last=rcv[j];int lost=0;
   for(int i=1;i<=last;i++)if(!arrived[j][i])lost++;
   printf("%s\"%s\":{\"sent\":%d,\"last\":%d,\"holes\":%d,\"last_tx\":%lld,\"last_rx\":%lld,\"first_missing_tx\":%lld,\"end_tx\":%lld}",j?",":"",tags[j],seq[j],last,lost,sent[j][last],arrived[j][last],sent[j][last+1],sent[j][seq[j]]);
 }
 printf("}}\n");fflush(stdout);OK(ended>0 && flush>0);
 return 0;
}

