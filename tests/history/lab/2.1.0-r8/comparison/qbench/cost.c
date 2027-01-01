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
#include <assert.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include "permit.c"
#undef PG_LOCK
#define PG_LOCK "/tmp/pg8-fixed-count"
#define main runtime_main
#include "runtime.c"
#undef main
typedef long long ns;
static ns clk(int id){struct timespec v;assert(!clock_gettime(id,&v));return (ns)v.tv_sec*1000000000LL+v.tv_nsec;}
static ns child_cpu(void){
 struct rusage r;assert(!getrusage(RUSAGE_CHILDREN,&r));
 return ((ns)r.ru_utime.tv_sec+r.ru_stime.tv_sec)*1000000000LL+((ns)r.ru_utime.tv_usec+r.ru_stime.tv_usec)*1000;
}
static int reads,seq[2];
static int read_once(lua_State *L) {
 ns start=clk(CLOCK_PROCESS_CPUTIME_ID);
 for(int j=0;j<reads;j++){
  lua_getglobal(L,"qa_read");assert(!lua_pcall(L,0,1,0));
  const char *v=lua_tostring(L,-1);assert(v&&strstr(v,"healthy_ifaces")&&strstr(v,"service_ifaces"));
  lua_pop(L,1);
 }
 ns elapsed=clk(CLOCK_PROCESS_CPUTIME_ID)-start;
 assert(write(seq[1],&elapsed,sizeof(elapsed))==sizeof(elapsed));
 return 0;
}
#define STR2(x) #x
#define STR(x) STR2(x)
int main(int argc,char **argv){
 assert(argc==4 && !access("/etc/pgvm-fixture",F_OK) && !access("/.proxy-guard-test-root",F_OK) && !access("/etc/config/proxy_guard",F_OK));
 assert(!unshare(CLONE_NEWNET) && !system("nft 'add table inet proxy_guard;add set inet proxy_guard service_ifaces { type ifname; timeout 6s; };add set inet proxy_guard healthy_ifaces { type ifname; timeout 6s; }'"));
 int jobs=atoi(argv[1]),number=atoi(argv[2]),block=atoi(argv[3]);assert((jobs==6||jobs==0)&&number>0&&number<=100&&block>=0&&block<=15);
 assert(20-syscall(SYS_getpriority,PRIO_PROCESS,0)==0&&syscall(SYS_sched_getscheduler,0)==SCHED_OTHER);
 alarm(120);assert(!pipe(seq));
 lua_State *L=luaL_newstate();assert(L);luaL_openlibs(L);
 assert(!luaL_dostring(L,"local n=assert(package.loadlib('/mnt/qa/lib" STR(REV) ".so','luaopen_proxy_guard_native'))();require 'luci.jsonc';assert(n.version=='2.1.0');function qa_read() return n.nft_query('policy') end"));
 struct pg_tick_io io={.inventory.fd=-1,.permit.fd=-1};
 lua_pushcfunction(L,read_once);
 ns x;
 reads=1;assert(!dispatch(L,MAIN,&io));assert(read(seq[0],&x,sizeof x)==sizeof x);
 pid_t pids[6]={0};
 for(int i=0;i<jobs;i++){
  pid_t a=fork();assert(a>=0);if(!a){prctl(PR_SET_PDEATHSIG,SIGTERM);alarm(130);volatile unsigned z=123;for(;;)z=z*57u+3u;}pids[i]=a;
 }
 usleep(320000);
 for(int i=0;i<number;i++)for(int j=0;j<4;j++){
  reads=((int[]){0,1,2,4})[(j+i+block)%4];
  ns a=clk(CLOCK_MONOTONIC),c=child_cpu(),b=clk(CLOCK_PROCESS_CPUTIME_ID);
  assert(!dispatch(L,MAIN,&io));
  ns p=clk(CLOCK_PROCESS_CPUTIME_ID)-b,k=child_cpu()-c,e=clk(CLOCK_MONOTONIC)-a;
  assert(read(seq[0],&x,sizeof x)==sizeof x);
  printf("%d %d %d %d %d %lld %lld %lld %lld\n",REV,block,jobs,i,reads,x,p,k,e);
 }
 for(int i=0;i<jobs;i++){
  int st;struct rusage ru;assert(!kill(pids[i],SIGTERM));assert(wait4(pids[i],&st,0,&ru)==pids[i]);
  assert(ru.ru_utime.tv_usec||ru.ru_utime.tv_sec);
 }
#if REV==8
 tick_queries(L,false);
#endif
 tick_close(&io);lua_close(L);
 return 0;
}
