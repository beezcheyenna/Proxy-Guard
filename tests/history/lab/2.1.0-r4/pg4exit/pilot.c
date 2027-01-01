#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#define _GNU_SOURCE
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <string.h>
#include <fcntl.h>
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <sys/syscall.h>
#include <unistd.h>
typedef long long ns;
static ns stamp(clockid_t id){struct timespec z;assert(!clock_gettime(id,&z));return (ns)z.tv_sec*1000000000LL+z.tv_nsec;}
static ns now(void){return stamp(CLOCK_MONOTONIC);}
struct point{ns t,complete; int rc;unsigned long flags;char state;};
static struct point checks[1800];
static int total;
static unsigned long long identity;
static int sample(int fd){
 assert(total<1800);
 struct point *q=&checks[total++];
 char buf[2048];q->t=now();int n=pread(fd,buf,sizeof(buf)-1,0);q->complete=now();
 if(n<1){q->rc=-1;return -1;}
 buf[n]=0;
 char *c=strrchr(buf,')');
 if(!c)return -1;
 char *save=NULL,*s=strtok_r(c+2," ",&save);
 for(int col=3;s&&col<=22;col++,s=strtok_r(NULL," ",&save)){
  if(col==3)q->state=s[0];
  if(col==9)q->flags=strtoul(s,NULL,10);
  if(col==22){unsigned long long a=strtoull(s,NULL,10);if(!identity)identity=a;
    if(!a||a!=identity){q->rc=-2;return -2;}
    q->rc=1;return (q->flags&4UL)!=0;
  }
 }
 return -1;
}
int main(int argc,char **argv){
 assert(!access("/.proxy-guard-test-root",F_OK)&&!access("/etc/pgvm-fixture",F_OK)&&argc==3);
 int pid=atoi(argv[1]);assert(pid>10);int ifidx=if_nametoindex("nikki");assert(ifidx>0);
 int pfd=syscall(SYS_pidfd_open,pid,0);
 char file[144];snprintf(file,sizeof(file),"/proc/%d/stat",pid);
 int statfd=open(file,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
 int nf=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_ROUTE);
 struct sockaddr_nl loc={.nl_family=AF_NETLINK,.nl_groups=RTMGRP_LINK};
 assert(pfd>=0&&statfd>=0&&nf>=0&&!bind(nf,(void*)&loc,sizeof(loc)));
 struct pollfd p[2]={{.fd=pfd,.events=POLLIN},{.fd=nf,.events=POLLIN}};
 assert(sample(statfd)==0&&identity&&poll(p,1,0)==0);
 ns before=stamp(CLOCK_PROCESS_CPUTIME_ID);ns start=now(),next=start+5000000,flag=0,down=0,deleted=0,exit_event=0;int err=0;
 puts("READY");fflush(stdout);
 while(now()-start<4400000000LL&&!exit_event){
  ns left=next-now();if(left<0)left=0;
  struct timespec ts={.tv_nsec=left};
  int n=ppoll(p,2,&ts,NULL);ns t=now();if(n<0&&errno==EINTR)continue;assert(n>=0);
  if(p[0].revents&(POLLIN|POLLHUP))exit_event=t;
  if(!exit_event&&t>=next){
   int q=sample(statfd);
   if(q==1&&!flag)flag=checks[total-1].complete;
   if(q<0)err++;
   next+=5000000;if(next<=t)next=t+5000000;
  }
  if(p[1].revents&POLLIN){
   char buf[16384] __attribute__((aligned(8)));struct sockaddr_nl sender={0};socklen_t len=sizeof sender;
   int size=recvfrom(nf,buf,sizeof(buf),0,(void*)&sender,&len);
   ns rec=now();
   if(size<0||sender.nl_pid)continue;
   for(struct nlmsghdr *h=(struct nlmsghdr*)buf;NLMSG_OK(h,size);h=NLMSG_NEXT(h,size)){
    if((h->nlmsg_type!=RTM_NEWLINK&&h->nlmsg_type!=RTM_DELLINK)||h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ifinfomsg)))continue;
    struct ifinfomsg *inf=NLMSG_DATA(h);
    if(inf->ifi_index!=ifidx)continue;
    if(h->nlmsg_type==RTM_NEWLINK&&!(inf->ifi_flags&IFF_UP)&&!down)down=rec;
    if(h->nlmsg_type==RTM_DELLINK&&!deleted)deleted=rec;
   }
  }
 }
 ns cost=stamp(CLOCK_PROCESS_CPUTIME_ID)-before;
 printf("PILOT %d %llu %d %lld %lld %lld %lld %lld %lld %d %d\n",pid,identity,ifidx,start,flag,down,deleted,exit_event,cost,total,err);
 puts("begin end tid state flags ok wchan");
 for(int i=0;i<total;i++){struct point* q=&checks[i];printf("%lld %lld %d %c %lu %d -\n",q->t,q->complete,pid,q->state?q->state:'?',q->flags,q->rc);}
 return exit_event?0:3;
}
