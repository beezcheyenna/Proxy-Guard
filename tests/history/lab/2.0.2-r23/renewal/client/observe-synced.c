#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <poll.h>
typedef long long ns;
static ns now(void) {
 struct timespec ts;
 if(clock_gettime(CLOCK_MONOTONIC,&ts)) exit(5);
 return (ns)ts.tv_sec*1000000000LL+ts.tv_nsec;
}
static int get(int dir,const char *key,char *buf,int cap){
 int fd=openat(dir,key,O_RDONLY|O_CLOEXEC);
 if(fd<0)return 0;
 int n=read(fd,buf,cap-1);close(fd);if(n<=0)return 0;
 buf[n]=0;return n;
}
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#define OK(x) do{if(!(x))return -1;}while(0)
struct event {ns at;int add;unsigned sequence;};
static int batch_count;
static struct event batches[100];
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
  ns now_ns=now();
  for(struct nlmsghdr *h=(void*)buf;NLMSG_OK(h,n);h=NLMSG_NEXT(h,n)){
   if(NFNL_SUBSYS_ID(h->nlmsg_type)!=NFNL_SUBSYS_NFTABLES)continue;
   int op=NFNL_MSG_TYPE(h->nlmsg_type);
   if(op!=NFT_MSG_DELSETELEM && op!=NFT_MSG_NEWSETELEM)continue;
   if(!memmem(h,h->nlmsg_len,"proxy_guard",12)||!memmem(h,h->nlmsg_len,"service_ifaces",15))continue;
   if (batch_count<100) batches[batch_count++]=(struct event){now_ns,op==NFT_MSG_DELSETELEM?0:1,h->nlmsg_seq};
  }
 }
 return seen;
}
struct sample {ns start, end, oncpu, waiting, times;int tid, cpu, call;char state;char wchan[64];};
static struct sample all[48000];
int main(int argc,char **argv){
 if(argc!=4||access("/etc/pgvm-fixture",F_OK)||access("/.proxy-guard-test-root",F_OK))return 1;
 int pid=atoi(argv[1]), target=atoi(argv[2]), delay=atoi(argv[3]);
 if(pid<=10||target<=10||delay<0||delay>1100)return 2;
 char base[128],buf[1024];
 snprintf(base,sizeof(base),"/proc/%d/task",pid);
 int pf=syscall(SYS_pidfd_open,target,0);if(pf<0)return 3;
 struct pollfd p={.fd=pf,.events=POLLIN};
 int sn=nl();if(sn<0)return 17;
 ns t0=now(),pidread=0;
 usleep((delay+10)*1000);
 int used=0;
 while(now()-t0<(delay+6200)*1000000LL&&(!pidread||now()-pidread<150000000LL)&&used<47990) {
   if(!pidread&&poll(&p,1,0)>0)pidread=now();
   read_nl(sn);
   DIR *dir=opendir(base);if(!dir)break;
   struct dirent *c;
   while((c=readdir(dir)) && used<47990){
    int tid=atoi(c->d_name);if(tid<=1)continue;
    struct sample *r=&all[used];
    r->start=now();r->tid=tid;r->cpu=-1;r->call=-9;
    int d=openat(dirfd(dir),c->d_name,O_RDONLY|O_DIRECTORY|O_CLOEXEC);if(d<0)continue;
    if(!get(d,"stat",buf,sizeof buf)){close(d);continue;}
    char *q=strrchr(buf,')');if(!q||!q[2]){close(d);continue;}q+=2;r->state=*q;
    for(int k=3;k<39&&q;k++){q=strchr(q,' ');if(q)q++;}
    if(q)r->cpu=atoi(q);
    if(get(d,"schedstat",buf,sizeof buf))sscanf(buf,"%lld %lld %lld",&r->oncpu,&r->waiting,&r->times);
    if(get(d,"syscall",buf,sizeof buf)&&buf[0]!='r')r->call=atoi(buf);
    if(!get(d,"wchan",r->wchan,sizeof r->wchan))strcpy(r->wchan,"-");
    r->wchan[strcspn(r->wchan,"\r\n ")]=0;
    close(d);r->end=now();used++;
   }
   closedir(dir);
   struct timespec w={.tv_nsec=270000};nanosleep(&w,NULL);
 }
 printf("# watch %d target %d pidfd_ready_ns %lld\n",pid,target,pidread);
 puts("start end tid state cpu oncpu wait times call wchan");
 for(int j=0;j<used;j++){struct sample *a=&all[j];
 printf("%lld %lld %d %c %d %lld %lld %lld %d %s\n",a->start,a->end,a->tid,a->state,a->cpu,a->oncpu,a->waiting,a->times,a->call,a->wchan);}
 for(int i=0;i<batch_count;i++)fprintf(stderr,"%lld %s %u\n",batches[i].at,batches[i].add?"add":"del",batches[i].sequence);
 return !used;
}
