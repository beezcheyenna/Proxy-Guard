#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#define PG_VERSION "2.1.0"
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sched.h>
#include <pthread.h>
#include <assert.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
typedef long long ns;
static ns clk(int id){ struct timespec v;assert(!clock_gettime(id,&v));return (ns)v.tv_sec*1000000000LL+v.tv_nsec; }
static ns now(void){return clk(CLOCK_MONOTONIC);}
static ns awaitcpu(void){char buf[160];ns cpu,wait;int f=open("/proc/thread-self/schedstat",O_RDONLY);assert(f>=0);int n=read(f,buf,sizeof(buf)-1);assert(n>0);buf[n]=0;close(f);assert(sscanf(buf,"%lld %lld",&cpu,&wait)==2);return wait;}
struct evt {ns a,b,spent,wait;long vol,inv;};
static _Thread_local struct evt ev;
static ssize_t metered_send(int fd,const void *p,size_t len,int fl,const struct sockaddr *dst,socklen_t sl){
 struct rusage a,b;getrusage(RUSAGE_THREAD,&a);ns w=awaitcpu(),c=clk(CLOCK_THREAD_CPUTIME_ID);
 ns t=now();ssize_t n=sendto(fd,p,len,fl,dst,sl);int rc=errno;ns u=now();
 c=clk(CLOCK_THREAD_CPUTIME_ID)-c;w=awaitcpu()-w;getrusage(RUSAGE_THREAD,&b);
 ev=(struct evt){t,u,c,w,b.ru_nvcsw-a.ru_nvcsw,b.ru_nivcsw-a.ru_nivcsw};errno=rc;return n;
}
#define sendto metered_send
#include "permit.c"
#undef sendto
static struct pg_permit grant={.name={"br-lan"},.count=1,.seconds=6},renew={.name={"br-lan"},.count=1,.seconds=6,.continuous=true};
static struct pg_writer service={.fd=-1},healthy={.fd=-1};
static void permit(enum pg_set set,struct pg_permit *p,struct pg_writer*w){
 if(set==PG_HEALTH){
  if(w->fd<0)w->fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_NETFILTER);
  assert(pg_tick_permit(PG_HEALTH,p,w));assert(w->fd>=0);
 } else {
  struct pg_pending tx=pg_permit_submit(set,p,w);assert(pg_permit_finish(tx));assert(w->fd>=0);
 }
}
#undef PG_LOCK
#define PG_LOCK "/tmp/r8-qtest"
#define main runtime_main
#include "runtime.c"
#undef main
#include <dirent.h>
static int mode,lag,tx[2],rx[2];
static int netfds(void) {
 DIR *dir=opendir("/proc/self/fd");assert(dir);
 struct dirent *e;int total=0;
 while((e=readdir(dir))) {
  if(e->d_name[0]=='.')continue;
  int fd=atoi(e->d_name),fam=0,prot=0;socklen_t z=sizeof(int);
  if(!getsockopt(fd,SOL_SOCKET,SO_DOMAIN,&fam,&z)&&fam==AF_NETLINK&&!getsockopt(fd,SOL_SOCKET,SO_PROTOCOL,&prot,&z)&&prot==NETLINK_NETFILTER){
    assert(fcntl(fd,F_GETFD)&FD_CLOEXEC);total++;
  }
 }
 closedir(dir);return total;
}
static void policy(lua_State*L,int expect) {
 lua_getglobal(L,"qa_policy");
 if(lua_pcall(L,0,1,0)){fprintf(stderr,"query failed %s\n",lua_tostring(L,-1));abort();}
 const char *text=lua_tostring(L,-1);assert(text&&strstr(text,"service_ifaces"));
 if(expect!=-1)assert((strstr(text,"fresh-8")!=NULL)==expect);
 lua_pop(L,1);
}
struct stats{ns start,end,p0,p1,cpu;int f0,f1;};
static int reader(lua_State*L) {
 if(mode<0) {policy(L,0);return 0;}
 if(mode==0){
  policy(L,0);
  assert(!system("nft 'add element inet proxy_guard healthy_ifaces { \"fresh-8\" }'"));
  policy(L,1);assert(!system("nft 'delete element inet proxy_guard healthy_ifaces { \"fresh-8\" }'"));
  for(int j=0;j<5;j++)policy(L,0);
  return 0;
 }
 struct stats v={0};
 v.f0=netfds();
 if(mode==1)permit(PG_HEALTH,&grant,&healthy);
 if(mode==2)permit(PG_SERVICE,&renew,&service);
 v.start=ev.a;v.end=ev.b;
 assert(write(tx[1],&lag,sizeof(int))==sizeof(int));
 ns cpu=clk(CLOCK_PROCESS_CPUTIME_ID);
 v.p0=now();policy(L,-1);v.p1=now();
 v.cpu=clk(CLOCK_PROCESS_CPUTIME_ID)-cpu;v.f1=netfds();
 assert(write(rx[1],&v,sizeof(v))==sizeof(v));
 return 0;
}
static int rev[2];
static void revoker(void) {
 prctl(PR_SET_PDEATHSIG,SIGTERM);
 int delay;
 for(;;) {
  assert(read(tx[0],&delay,sizeof(int))==sizeof(int));
  if(delay<0)_exit(0);
  usleep(delay);
  assert(pg_service_revoke());ns end=now();
  assert(write(rev[1],&ev,sizeof(ev))==sizeof(ev));
  assert(write(rev[1],&end,sizeof(end))==sizeof(end));
 }
}
int main(int argc,char**argv) {
 assert(argc==4&&!access("/etc/pgvm-fixture",F_OK)&&!access("/.proxy-guard-test-root",F_OK)&&!access("/etc/config/proxy_guard",F_OK));
 assert(!unshare(CLONE_NEWNET));
 assert(!system("nft 'add table inet proxy_guard; add set inet proxy_guard service_ifaces { type ifname; timeout 6s; }; add set inet proxy_guard healthy_ifaces { type ifname; timeout 6s; }'"));
 int jobs=atoi(argv[1]),number=atoi(argv[2]),release=atoi(argv[3]);
 assert((jobs==6||jobs==0)&&number>0&&number<=100&&release==REV);
 assert(20-syscall(SYS_getpriority,PRIO_PROCESS,0)==0&&syscall(SYS_sched_getscheduler,0)==SCHED_OTHER);
 assert(!pipe(tx)&&!pipe(rx)&&!pipe(rev));
 alarm(400);
 pid_t r=fork();assert(r>=0);if(!r)revoker();
 lua_State *L=luaL_newstate();assert(L);luaL_openlibs(L);
 assert(!luaL_dostring(L,"local n=require 'proxy_guard_native';require 'luci.jsonc';assert(n.version=='2.1.0');function qa_policy() return n.nft_query('policy') end"));
 struct pg_tick_io io={.inventory.fd=-1,.permit.fd=-1};
 lua_pushcfunction(L,reader);
 int base=netfds();
 mode=-1;assert(!dispatch(L,MAIN,&io));int steady=netfds();
 fprintf(stderr,"cold=%d warm=%d\n",base,steady);
 assert(steady==base+(release==8?6:2));
 mode=0;assert(!dispatch(L,MAIN,&io));assert(netfds()==steady);
 fprintf(stderr,"seven current reads with insert/delete and overflow passed\n");
 permit(PG_HEALTH,&grant,&healthy);
 pid_t pids[6]={0};
 for(int i=0;i<jobs;i++){
  pid_t x=fork();assert(x>=0);if(!x){prctl(PR_SET_PDEATHSIG,SIGTERM);alarm(410);volatile unsigned z=1;for(;;)z=z*57u+3u;}pids[i]=x;
 }
 usleep(300000);
 puts("release jobs iteration mode delay send0 send1 query0 query1 query_cpu revoke0 revoke1 revoke_cpu sched_wait end before after");
 for(int i=0;i<number;i++) for(int j=0;j<2;j++){
  mode=1+((i+j)%2);lag=i%2?500:1500;
  permit(PG_SERVICE,&grant,&service);
  assert(!dispatch(L,MAIN,&io));
  struct stats v;struct evt aux;ns end;
  assert(read(rx[0],&v,sizeof(v))==sizeof(v));
  assert(read(rev[0],&aux,sizeof(aux))==sizeof(aux));assert(read(rev[0],&end,sizeof(end))==sizeof(end));
  assert(netfds()==steady+2);
  printf("%d %d %d %d %d %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %d %d\n",release,jobs,i,mode,lag,v.start,v.end,v.p0,v.p1,v.cpu,aux.a,aux.b,aux.spent,aux.wait,end,v.f0,v.f1);
  fflush(stdout);
 }
 lag=-1;assert(write(tx[1],&lag,sizeof(int))==sizeof(int));int st;assert(waitpid(r,&st,0)==r&&st==0);
 for(int i=0;i<jobs;i++){kill(pids[i],SIGTERM);waitpid(pids[i],NULL,0);}
 assert(!system("! nft list set inet proxy_guard service_ifaces|grep -q br-lan"));
#if REV==8
 tick_queries(L,false);
#endif
 tick_close(&io);close(healthy.fd);close(service.fd);assert(netfds()==base);
 lua_close(L);fprintf(stderr,"all descriptors released\n");
}
