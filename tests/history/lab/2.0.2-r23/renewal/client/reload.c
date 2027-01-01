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
#include <sys/stat.h>
static long matched=0;
static int busy(void){
 char line[384];FILE *f=fopen("/proc/locks","re");OK(f);
 int rc=0;
 while(fgets(line,sizeof(line),f)){
   long pid; unsigned long long ino;
   if (sscanf(line,"%*s FLOCK ADVISORY WRITE %ld %*x:%*x:%llu",&pid,&ino)==2 && ino==(unsigned long long)matched){rc=1;break;}
 }
 fclose(f);return rc;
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
 struct stat st;OK(!stat("/var/run/fw4.lock",&st));matched=(long)st.st_ino;
 ns ready=0,acquired=0,unlocked=0,check=0;
 int nf=nl();ns start=time_ns(),killat=start+(delay+180)*1000000LL;
 ns next=start,ended=0,requested=0,lower=0,signal_done=0,flush=0,stop=0;
 struct pollfd p={.fd=pf,.events=POLLIN};
 ns maxgap=0,prev=0;
 for(;;){
  ns t=time_ns();
  if(!ready && t>=killat){
   int a=open("/mnt/out/reload-begin",O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);OK(a>=0);close(a);ready=t;
  }
  if(ready && !unlocked && t>=check){
    int held=busy();
    if(!acquired && held)acquired=time_ns();
    if(acquired && !held)unlocked=time_ns();
    check=t+500000LL;
  }
  if(!requested && acquired){
   for(int j=0;j<4;j++){if(rcv[j]<35)fprintf(stderr,"no path %s %d/%d\n",tags[j],rcv[j],seq[j]);OK(rcv[j]>=35 && seq[j]-rcv[j]<16);}
   OK(!poll(&p,1,0));read_nl(nf);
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
   next=t+PERIOD;
  }
  for(int j=0;j<4;j++)drain(j);
  ns f=read_nl(nf);
  if(f && requested && !flush){flush=f;stop=f+950000000LL;}
  if((stop && t>=stop) || t>killat+3600000000LL)break;
  if(!requested || (ended && (t-ended>8000000LL || flush))) {
    struct timespec w={.tv_sec=0,.tv_nsec=68000};nanosleep(&w,NULL);
  }
 }
 fprintf(stderr,"timeline %lld %lld %lld\n",ready,acquired,unlocked);
 printf("{\"pid\":%d,\"kill_ns\":%lld,\"signal_done_ns\":%lld,\"last_live_ns\":%lld,\"exit_ns\":%lld,\"flush_ns\":%lld,\"maxgap_ns\":%lld,\"paths\":{",pid,requested,signal_done,lower,ended,flush,maxgap);
 for(int j=0;j<4;j++){
   int last=rcv[j];int lost=0;
   for(int i=1;i<=last;i++)if(!arrived[j][i])lost++;
   printf("%s\"%s\":{\"sent\":%d,\"last\":%d,\"holes\":%d,\"last_tx\":%lld,\"last_rx\":%lld,\"first_missing_tx\":%lld,\"end_tx\":%lld}",j?",":"",tags[j],seq[j],last,lost,sent[j][last],arrived[j][last],sent[j][last+1],sent[j][seq[j]]);
 }
 printf("}}\n");fflush(stdout);OK(ended>0);
 return 0;
}

