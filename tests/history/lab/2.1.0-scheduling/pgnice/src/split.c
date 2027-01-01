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
#include <dlfcn.h>
struct nft_ctx;
struct nft_api {
    void *handle;
    struct nft_ctx *(*create)(uint32_t);
    void (*destroy)(struct nft_ctx *);
    void (*flags)(struct nft_ctx *,unsigned int);
    int (*out)(struct nft_ctx *);
    int (*err)(struct nft_ctx *);
    int (*exec)(struct nft_ctx *,const char *);
    const char *(*buffer)(struct nft_ctx *);
};

static bool load_nft(struct nft_api *n)
{
    if (n->handle) return true;
    // json-c and Jansson both define json_object_iter_next with incompatible
    // signatures. Do not enter nftables in a host that exports either globally.
    if (dlsym(RTLD_DEFAULT,"json_object_iter_next")) return false;
    void *so = dlopen("libnftables.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!so) return false;
#define LOAD(member, function) do { \
    n->member = dlsym(so, #function); \
    if (!n->member) { dlclose(so); return false; } \
} while (0)
    LOAD(create,nft_ctx_new);
    LOAD(destroy,nft_ctx_free);
    LOAD(flags,nft_ctx_output_set_flags);
    LOAD(out,nft_ctx_buffer_output);
    LOAD(err,nft_ctx_buffer_error);
    LOAD(exec,nft_run_cmd_from_buffer);
    LOAD(buffer,nft_ctx_get_output_buffer);
#undef LOAD
    n->handle = so;
    return true;
}

// Other callers (including LuCI and CLI processes) have no tick context.

static struct nft_api api;
static struct nft_ctx *readpolicy(void) {
 struct nft_ctx *ctx=api.create(0);assert(ctx);
 api.flags(ctx,1U<<4);assert(!api.out(ctx)&&!api.err(ctx));
 assert(!api.exec(ctx,"list table inet proxy_guard\n"));const char *doc=api.buffer(ctx);assert(doc&&strstr(doc,"service_ifaces"));
 char *copy=strdup(doc);assert(copy&&strstr(copy,"healthy_ifaces"));free(copy);
 return ctx;
}
static ns fetch1,fetch2,free1,free2;
static void *worker(void *unused){
 (void)unused;
 assert(load_nft(&api));assert(!setenv("TZ","UTC0",1));tzset();
 api.destroy(readpolicy());
 permit(PG_HEALTH,&grant,&healthy);
 for(;;){
  take(start);if(kind<0)break;
  struct nft_ctx *held=NULL;
  fetch1=fetch2=free1=free2=0;
  if(kind==1||kind==2||kind==3){permit(PG_SERVICE,&renew,&service);other_a=ev.a;other_b=ev.b;}
  if(kind==4||kind==5||kind==6){permit(PG_HEALTH,&grant,&healthy);other_a=ev.a;other_b=ev.b;}
  origin=now();give(ready);
  if(kind==2||kind==3||kind==5||kind==6||kind==7){
   fetch1=now();held=readpolicy();fetch2=now();
   if(kind==3||kind==6||kind==7){
    free1=now();api.destroy(held);free2=now();held=NULL;
   }
  }
  take(finish);
  if(held){free1=now();api.destroy(held);free2=now();}
  close_a=free1;close_b=free2;
  give(done);
 }
 return NULL;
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
 puts("jobs nice cycle kind delay origin grant_end other_send_start other_send_end free_start free_end send_start send_end cpu schedwait vol invol ack_and_close fetch_start fetch_end");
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
    printf("%d %d %d %d %d %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %ld %ld %lld %lld %lld\n",jobs,val,round,kind,delay,origin,grant_end,other_a,other_b,close_a,close_b,ev.a,ev.b,ev.spent,ev.wait,ev.vol,ev.inv,end-ev.b,fetch1,fetch2);
   }
  }
  fflush(stdout);
 }
 kind=-1;give(start);assert(!pthread_join(task,NULL));
 for(int i=0;i<jobs;i++){kill(pids[i],SIGTERM);waitpid(pids[i],NULL,0);}
 assert(!system("nft list set inet proxy_guard service_ifaces |grep -q 'type ifname' && ! nft list set inet proxy_guard service_ifaces |grep -q br-lan"));
 return 0;
}

