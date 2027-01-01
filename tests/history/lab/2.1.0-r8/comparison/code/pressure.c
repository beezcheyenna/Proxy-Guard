#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#include <assert.h>
#include <fcntl.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include "peer-permit.c"
static long long stamp(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (long long)t.tv_sec*1000000000LL+t.tv_nsec;}
int main(int argc,char **argv) {
 assert(argc==3&&!access("/etc/pgvm-fixture",F_OK)&&!access("/.proxy-guard-test-root",F_OK));
 int mode=atoi(argv[1]);assert(mode>=0&&mode<=2);
 int f=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_NETFILTER);
 struct sockaddr_nl a={.nl_family=AF_NETLINK,.nl_groups=1u<<(NFNLGRP_NFTABLES-1)};
 assert(f>=0&&!bind(f,(void*)&a,sizeof(a)));
 struct pg_writer writer={.fd=-1};
 struct pg_permit rule={.name={"test0"},.count=1,.seconds=15};
 long long base=atoll(argv[2]);
 for(int i=0;i<168;i++){
  long long start=base+i*250000000LL;
  struct timespec t={start/1000000000LL,start%1000000000LL};assert(!clock_nanosleep(CLOCK_MONOTONIC,TIMER_ABSTIME,&t,NULL));
  long long b=stamp(),done=b;
  if(mode){
   if(writer.fd<0)writer.fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_NETFILTER);
   assert(writer.fd>=0&&pg_tick_permit(PG_HEALTH,&rule,&writer));done=stamp();
   if(mode==2){assert(!close(writer.fd));writer.fd=-1;}
  }
  long long last=stamp();int add=0,del=0,n;
  char buf[65536] __attribute__((aligned(8)));
  while((n=recv(f,buf,sizeof(buf),MSG_DONTWAIT))>0){
   for(struct nlmsghdr*h=(void*)buf;NLMSG_OK(h,n);h=NLMSG_NEXT(h,n)){
    if(NFNL_SUBSYS_ID(h->nlmsg_type)!=NFNL_SUBSYS_NFTABLES)continue;
    if(!memmem(h,h->nlmsg_len,"proxy_guard",12)||!memmem(h,h->nlmsg_len,"service_ifaces",15))continue;
    add+=NFNL_MSG_TYPE(h->nlmsg_type)==NFT_MSG_NEWSETELEM;
    del+=NFNL_MSG_TYPE(h->nlmsg_type)==NFT_MSG_DELSETELEM;
   }
  }
  assert(n<0&&(errno==EWOULDBLOCK||errno==EAGAIN));
  printf("%d %lld %lld %lld %d %d\n",i,b,done,last,add,del);
 }
 if(writer.fd>=0)close(writer.fd);
 close(f);return 0;
}
