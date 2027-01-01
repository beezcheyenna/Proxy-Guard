#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
// Instrument the release-specific serial runner inside a disposable guest.
// Only the hookless lab_measure table is written by this additional writer.
#define PG_VERSION "2.1.0"
#include "pg.h"
#undef PG_LOCK
#define PG_LOCK "/tmp/r8-wiretest"
#define main runtime_main
#include "runtime.c"
#undef main
#include <assert.h>
#include <sys/syscall.h>
#include <sys/resource.h>
#include <dirent.h>
#include "peer-permit.c"
typedef long long ns;
static ns tick(clockid_t c){struct timespec t;assert(!clock_gettime(c,&t));return (ns)t.tv_sec*1000000000LL+t.tv_nsec;}
static ns now(void){return tick(CLOCK_MONOTONIC);}
static int ready[2],go[2],active[2],finish[2],tracking[2],cold=1;
static pid_t runner;
static void give(int p[2]){assert(write(p[1],"x",1)==1);}
static void take(int p[2]){char x;assert(read(p[0],&x,1)==1);}
struct marker { ns begin,end,read0,read1,cpu;int fds,final; };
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
static int reader(lua_State *L){
 lua_getfield(L,LUA_REGISTRYINDEX,PG_TICK_IO);struct pg_tick_io *io=lua_touserdata(L,-1);
 assert(io && io->worker==getpid() && io->permit.fd>=0);lua_pop(L,1);
 struct marker v={.fds=netfds()};
 struct pg_permit rule={.name={"test0"},.count=1,.seconds=15};
 if(!cold){assert(v.fds==(REV==8?6:2));give(ready);take(go);}
 v.begin=now();assert(pg_tick_permit(PG_HEALTH,&rule,&io->permit));v.end=now();
 if(!cold)give(active);
 v.read0=now();ns c=tick(CLOCK_PROCESS_CPUTIME_ID);
 lua_getglobal(L,"test_policy");assert(!lua_pcall(L,0,1,0));
 const char *text=lua_tostring(L,-1);assert(text&&strstr(text,"service_ifaces")&&strstr(text,"healthy_ifaces"));
 lua_pop(L,1);
 v.cpu=tick(CLOCK_PROCESS_CPUTIME_ID)-c;v.read1=now();assert(!io->failed);
 v.final=netfds();assert(v.final==v.fds-(!cold && REV==8));
 if(!cold){assert(write(tracking[1],&v,sizeof(v))==sizeof(v));take(finish);}
 return 0;
}
void begin_scenario(void){
 assert(!access("/etc/pgvm-fixture",F_OK)&&!access("/.proxy-guard-test-root",F_OK));
 assert(!pipe(ready)&&!pipe(go)&&!pipe(active)&&!pipe(finish)&&!pipe(tracking));
 runner=fork();assert(runner>=0);
 if(!runner){
  assert(!prctl(PR_SET_PDEATHSIG,SIGTERM));alarm(10);
  assert(20-syscall(SYS_getpriority,PRIO_PROCESS,0)==0);
  lua_State *L=luaL_newstate();assert(L);luaL_openlibs(L);
  assert(!luaL_dostring(L,"local n=require 'proxy_guard_native';require 'luci.jsonc';assert(n.version=='2.1.0');function test_policy() return n.nft_query('policy') end"));
  lua_pushcfunction(L,reader);struct pg_tick_io io={.inventory.fd=-1,.permit.fd=-1};
  assert(!dispatch(L,MAIN,&io));cold=0;assert(!dispatch(L,MAIN,&io));
#if REV==8
  tick_queries(L,false);
#endif
  tick_close(&io);lua_close(L);_exit(0);
 }
 close(ready[1]);close(active[1]);close(tracking[1]);
 take(ready);
}
void fire_case(void){
 const char*s=getenv("QA_COLLISION");assert(s);
 give(go);take(active);usleep((atoi(s)%2)?48000:24000);
}
void collect_scenario(int pid){
 give(finish);struct marker v;int status;
 assert(read(tracking[0],&v,sizeof(v))==sizeof(v));assert(waitpid(runner,&status,0)==runner&&status==0);
 char fn[128];snprintf(fn,sizeof(fn),"/mnt/out/query-%d.tsv",pid);
 FILE*f=fopen(fn,"w");assert(f);fprintf(f,"rev delay write_start write_end query_start query_end cpu before after\n%d %d %lld %lld %lld %lld %lld %d %d\n",REV,(atoi(getenv("QA_COLLISION"))%2)?48:24,v.begin,v.end,v.read0,v.read1,v.cpu,v.fds,v.final);fclose(f);
}
