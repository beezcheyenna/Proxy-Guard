#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
// Private host-only IPC test. Substitute eventfds, never send netlink requests.
#include <assert.h>
#include <sys/eventfd.h>
#include "../src/package/src/pg.h"
#undef PG_RUN
#define PG_RUN "./"
#undef PG_LOCK
#define PG_LOCK "./unit"
#define main runtime_main
#include "../src/package/src/runtime.c"
#undef main
static unsigned opened,fail_open;
int __wrap_socket(int family,int flags,int protocol) {
    assert(family==AF_NETLINK && protocol==NETLINK_NETFILTER);
    assert(flags==(SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK));
    if(fail_open){--fail_open;errno=EMFILE;return -1;}
    ++opened;
    return eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
}
static enum role expect;
static int action;
static int mock(lua_State *L) {
    lua_getfield(L,LUA_REGISTRYINDEX,PG_TICK_IO);
    if(expect==SUPERVISOR){if(!lua_isnil(L,-1))_exit(31);return 0;}
    struct pg_tick_io *a=lua_touserdata(L,-1);
    if(!a || a->worker!=getpid() || a->failed || a->scope!=(expect==BEAT?PG_HEARTBEAT:PG_HEALTH))_exit(32);
    if(a->inventory.serial!=a->permit.serial || a->permit.serial+PG_TICK_SPAN!=a->limit)_exit(33);
    if(action==4){if(a->inventory.fd!=-1 || a->permit.fd<0)_exit(34);return 0;}
    if(a->inventory.fd<0 || a->permit.fd<0 || a->inventory.fd==a->permit.fd)_exit(35);
    if(action==1) a->failed=true;
    if(action==2)return luaL_error(L,"unit test");
    if(action==3)_exit(123);
    return 0;
}
static void verify_channel(enum role r) {
    struct pg_tick_io a={.inventory.fd=-1,.permit.fd=-1};
    expect=r;action=0;
    lua_State *L=luaL_newstate();assert(L);
    lua_pushcfunction(L,mock);
    unsigned base=opened;
    assert(dispatch(L,r,&a)==0);
    if(r==SUPERVISOR){assert(opened==base && !a.limit);lua_close(L);return;}
    assert(opened==base+2 && a.limit==PG_TICK_SPAN);
    int fd1=a.inventory.fd,fd2=a.permit.fd;
    for(unsigned i=2;i<=UINT32_MAX/PG_TICK_SPAN;i++){
        tick_begin(&a,r);
        assert(a.inventory.fd==fd1 && a.permit.fd==fd2);
        assert(a.limit==i*PG_TICK_SPAN && a.inventory.serial==a.limit-PG_TICK_SPAN);
    }
    assert(opened==base+2);
    assert(dispatch(L,r,&a)==0 && a.limit==PG_TICK_SPAN && opened==base+4);
    int lockfd=open(roles[r].lock,O_RDWR);
    assert(lockfd>=0 && !flock(lockfd,LOCK_EX|LOCK_NB));
    assert(dispatch(L,r,&a)==75 && a.limit==2*PG_TICK_SPAN && opened==base+4);
    close(lockfd);
    action=1;
    assert(dispatch(L,r,&a)==0);
    assert(!a.limit && a.inventory.fd<0 && a.permit.fd<0);
    action=4;fail_open=1;
    assert(dispatch(L,r,&a)==0 && a.inventory.fd<0 && a.permit.fd>=0);
    action=0;
    assert(!dispatch(L,r,&a) && a.inventory.fd>=0 && a.permit.fd>=0);
    action=2;assert(dispatch(L,r,&a)==1 && !a.limit);
    action=3;assert(dispatch(L,r,&a)==123 && !a.limit);
    assert(a.inventory.fd==-1 && a.permit.fd==-1);
    tick_close(&a);
    lua_close(L);
}
int main(void) {
    verify_channel(MAIN);verify_channel(BEAT);verify_channel(SUPERVISOR);
    puts("PASS both roles through all 1048575 sequence windows, rollover, lock busy, bad reply, partial failure, error, exit and supervisor isolation");
}
