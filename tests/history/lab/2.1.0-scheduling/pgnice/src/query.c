#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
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
static int start[2],ready[2],finish[2],done[2],kind;static ns other_a,other_b,close_a,close_b,origin;
static void give(int *fd){assert(write(fd[1],"*",1)==1);}
static void take(int *fd){char c;assert(read(fd[0],&c,1)==1);}
#include <lua.h>
#include <lualib.h>
#include <lauxlib.h>
static void query(lua_State *L){
 lua_getglobal(L,"qa_policy");
 if(lua_pcall(L,0,1,0)){
  fprintf(stderr,"query failed %s\n",lua_tostring(L,-1));abort();
 }
 const char *text=lua_tostring(L,-1);assert(text&&strstr(text,"service_ifaces"));
 lua_pop(L,1);
}
static void *worker(void *unused){
 (void)unused;
 lua_State *L=luaL_newstate();assert(L);
 luaL_openlibs(L);
 const char *body=
 "local n=require 'proxy_guard_native'; assert(n.version=='2.1.0');"
 "local first=n.nft_query('policy');"
 "if first then io.stderr:write('native policy query\\n'); function qa_policy() return n.nft_query('policy') end "
 "else io.stderr:write('nft CLI fallback\\n'); function qa_policy() local f=assert(io.popen('TZ=UTC0 nft -j list table inet proxy_guard')); local t=f:read('*a');f:close();return t end end";
 if(luaL_dostring(L,body)){fprintf(stderr,"Lua init: %s\n",lua_tostring(L,-1));abort();}
 query(L);
 permit(PG_HEALTH,&grant,&healthy);
 for(;;){
  take(start);if(kind<0)break;
  int fd=-1;
  if(kind==1||kind==7){permit(PG_SERVICE,&renew,&service);other_a=ev.a;other_b=ev.b;}
  if(kind==2||kind==3||kind==5||kind==6){permit(PG_HEALTH,&grant,&healthy);other_a=ev.a;other_b=ev.b;}
  origin=now();give(ready);
  if(kind==3||kind==4||kind==7){
   close_a=now();query(L);close_b=now();
  }else if(kind==5||kind==6){
   struct pg_inventory state;
   close_a=now();assert(pg_inventory_open(&state,false,&fd));assert(fd>=0&&state.main);
   if(kind==5){assert(!close(fd));fd=-1;}
   close_b=now();
  }
  take(finish);
  if(fd!=-1)close(fd);
  give(done);
 }
 lua_close(L);return NULL;
}

int main(int argc,char**argv){
 assert(argc==4&&!access("/etc/pgvm-fixture",F_OK)&&!access("/.proxy-guard-test-root",F_OK)&&!access("/etc/config/proxy_guard",F_OK));
 assert(!unshare(CLONE_NEWNET));
 assert(system("nft 'add table inet proxy_guard; add set inet proxy_guard service_ifaces { type ifname; timeout 6s; }; add set inet proxy_guard healthy_ifaces { type ifname; timeout 6s; }'")==0);
 int jobs=atoi(argv[1]),number=atoi(argv[2]),seed=atoi(argv[3]);
 assert((jobs==6||jobs==0)&&number>0&&number<=80);
 assert(!pipe(start)&&!pipe(ready)&&!pipe(finish)&&!pipe(done));
 alarm(420);
 pid_t pids[6]={0};
 for(int i=0;i<jobs;i++){
  pid_t x=fork();assert(x>=0);if(!x){prctl(PR_SET_PDEATHSIG,SIGTERM);alarm(418);volatile unsigned z=1;for(;;)z=z*57u+3u;}pids[i]=x;
 }
 pthread_t task;assert(!pthread_create(&task,NULL,worker,NULL));
 puts("jobs nice cycle kind delay origin grant_end other_send_start other_send_end query_start query_end send_start send_end cpu schedwait vol invol ack_and_close");
 int values[]={0,-5,-10};
 for(int round=0;round<number;round++){
  for(int offset=0;offset<3;offset++){
   int val=values[(seed+offset+round)%3];assert(!setpriority(PRIO_PROCESS,0,val));assert(20-syscall(SYS_getpriority,PRIO_PROCESS,0)==val&&syscall(SYS_sched_getscheduler,0)==SCHED_OTHER);
   for(int idx=0;idx<8;idx++){
    kind=(idx*3+round+offset+seed)%8;
    other_a=other_b=close_a=close_b=0;
    permit(PG_SERVICE,&grant,&service);ns grant_end=ev.b;
    give(start);take(ready);
    int delay=(round%2)?500:1500;usleep(delay);
    assert(pg_service_revoke());ns end=now();give(finish);take(done);
    printf("%d %d %d %d %d %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %ld %ld %lld\n",jobs,val,round,kind,delay,origin,grant_end,other_a,other_b,close_a,close_b,ev.a,ev.b,ev.spent,ev.wait,ev.vol,ev.inv,end-ev.b);
   }
  }
  fflush(stdout);
 }
 kind=-1;give(start);assert(!pthread_join(task,NULL));
 for(int i=0;i<jobs;i++){kill(pids[i],SIGTERM);waitpid(pids[i],NULL,0);}
 assert(!system("nft list set inet proxy_guard service_ifaces |grep -q 'type ifname' && ! nft list set inet proxy_guard service_ifaces |grep -q br-lan"));
 return 0;
}

