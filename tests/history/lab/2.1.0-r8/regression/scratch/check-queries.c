#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
// Host-only lifetime test. All sockets are substituted, no Netfilter on host.
#include <assert.h>
#include <sys/eventfd.h>
#include "../src/package/src/pg.h"
#undef PG_RUN
#define PG_RUN "./"
#undef PG_LOCK
#define PG_LOCK "./role"
#define main runtime_main
#include "../src/package/src/runtime.c"
#undef main
#define number native_number
#include "../src/package/src/native.c"
struct nft_ctx {int fd,used;};
static int opened,closed,action,invalid,seq;
int __wrap_socket(int family,int flags,int protocol) {
 assert(family==AF_NETLINK && protocol==NETLINK_NETFILTER && (flags&SOCK_CLOEXEC));
 return eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
}
int __wrap_getsockopt(int fd,int level,int key,void *out,socklen_t *len){
 assert(fd>=3&&level==SOL_SOCKET&&*len==sizeof(int));
 assert(key==SO_DOMAIN||key==SO_PROTOCOL);
 *(int*)out=key==SO_DOMAIN?AF_NETLINK:(invalid?NETLINK_ROUTE:NETLINK_NETFILTER);return 0;
}
static struct nft_ctx *new_ctx(uint32_t flags){
 assert(!flags);
 struct nft_ctx *c=calloc(1,sizeof(*c));assert(c);
 c->fd=eventfd(0,EFD_NONBLOCK);assert(c->fd>=3);opened++;return c;
}
static void free_ctx(struct nft_ctx *c){assert(!close(c->fd));closed++;free(c);}
static void flags_ctx(struct nft_ctx *c,unsigned f){assert(f==16&&!c->used);}
static int buf_ctx(struct nft_ctx *c){return action==3;}
static int dump(struct nft_ctx *c,const char *q){
 assert(!c->used && (!strcmp(q,"list table inet proxy_guard\n")||!strcmp(q,"list tables\n")));
 c->used=++seq;
 if(action==4)assert(!eventfd_write(c->fd,1));
 if(action==5)raise(SIGKILL);
 return action==2;
}
static const char *output(struct nft_ctx *c){static char buf[22];snprintf(buf,sizeof(buf),"%d",c->used);return buf;}
static int run_test(lua_State *L){
 int before=opened;
 lua_settop(L,0);
 struct pg_tick_io *io=tick_io(L);
 assert(io && io->worker==getpid());
 bool borrowed=queries.count!=0;
 int period=borrowed&&action==0?6:1;
 for(int i=0;i<period;i++){
  lua_pushcfunction(L,nft_query);lua_pushliteral(L,"policy");lua_call(L,1,1);
  bool bad=action!=0;
  assert(lua_isnil(L,-1)==bad&&io->failed==bad);
  if(!bad)assert(lua_tointeger(L,-1)==i+1);
  lua_pop(L,1);
  if(bad)return 0;
 }
 assert(opened==before+(borrowed?2:1));
 lua_pushcfunction(L,nft_query);lua_pushliteral(L,"tables");lua_call(L,1,1);
 assert(opened==before+(borrowed?3:2));
 return 0;
}
int main(void){
 lua_State *L=luaL_newstate();assert(L);
 nftlib=(struct nft_api){(void*)1,new_ctx,free_ctx,flags_ctx,buf_ctx,buf_ctx,dump,output};
 lua_pushcfunction(L,nft_channels);lua_setfield(L,LUA_REGISTRYINDEX,PG_TICK_QUERIES);
 lua_pushcfunction(L,run_test);
 struct pg_tick_io a={.inventory.fd=-1,.permit.fd=-1};
 for(int i=1;i<=5;i++){
  action=0;assert(!dispatch(L,MAIN,&a));assert(queries.count==4&&queries.owner==getpid());
  for(int j=0;j<4;j++)assert(fcntl(queries.slots[j].fd,F_GETFD)==FD_CLOEXEC);
  int last=opened;for(int j=0;j<8;j++)assert(!dispatch(L,MAIN,&a));
  assert(opened==last&&queries.count==4);
  action=i;
  if(i==1)assert(!eventfd_write(queries.slots[3].fd,1));
  assert(dispatch(L,MAIN,&a)==(i==5));
  assert(!queries.count&&opened==closed&&!queries.owner&&!a.limit);
 }
 invalid=1;action=0;assert(!dispatch(L,BEAT,&a));assert(!queries.count);
 assert(!dispatch(L,BEAT,&a));assert(opened==closed);
 tick_queries(L,false);tick_close(&a);
 lua_close(L);
 puts("PASS cold start, reuse, fresh reads, overflow, FD_CLOEXEC, queued and trailing replies, command and buffer error, killed worker, fallback, release");
}
int pg_signature(lua_State *L){abort();}
void pg_net_register(lua_State *L){abort();}
