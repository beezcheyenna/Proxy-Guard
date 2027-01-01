if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
s=P('src/tests/native_lease_test.c').read_text().replace('../package/src/','')
s=s.replace('#include "lease-watch.h"',r'''
static atomic_int mode31,reads31;
static unsigned long long expected;
static ssize_t feed31(int fd,void *out,size_t cap,off_t pos){
    assert(fcntl(fd,F_GETFD)>=0 && !pos);
    int value=atomic_load(&mode31);
    int n=snprintf(out,cap,"%d (core) R 1 2 3 4 5 %d 7 8 9 10 11 12 13 14 15 16 17 18 %llu 4096 5 0 1 2 3 4 256 %u 256 0",getpid(),value<0 ? 4:0,expected,value<0 ? 0:(unsigned)value);
    assert(n>0 && (size_t)n<cap);
    atomic_fetch_add(&reads31,1);
    return n;
}
#define pread feed31
#include "lease-watch.h"
#undef pread''')
s=s.replace('int main(void)',r'''
static void probe(const struct pg_permit *p,int role,int lock,bool busy){
    struct pg_proc proc;
    assert(pg_process(getpid(),&proc));
    bind_target(role,false); expected=proc.start;
    pw_slots[0].id=(struct pw_id){getpid(),proc.start};
    atomic_store(&mode31,16384);
    assert(lease_grant(p,true,42));
    assert(lease_grant(p,true,42));
    if(busy)assert(!flock(lock,LOCK_EX|LOCK_NB));
    int at=atomic_load(&reads31);
    for(int i=0;i<5000 && atomic_load(&reads31)-at<3;i++)usleep(500);
    assert(atomic_load(&reads31)-at>=3 && atomic_load(&gate));
    atomic_store(&mode31,256);
    if(role==PW_MANAGER){
        at=atomic_load(&reads31);
        for(int i=0;i<5000 && atomic_load(&reads31)-at<3;i++)usleep(500);
        assert(atomic_load(&reads31)-at>=3 && atomic_load(&gate));
        atomic_store(&mode31,-1);
    }
    wait_clear();
    if(busy)assert(!flock(lock,LOCK_UN));
    assert(!poll(&(struct pollfd){ready_fd,POLLIN,0},1,0));
    int saved=sends;
    assert(!lease_grant(p,true,42) && sends==saved && !atomic_load(&gate));
    assert((pw_exits&role) && (pw_exits&PW_EXITING));
    reset_target();
}
int main(void)''')
s=s.replace('    stat_checks();','''    for(int sample=0;sample<8;sample++) {
        probe(&p,PW_CORE,lock,sample%2);
        probe(&p,PW_MANAGER,lock,sample%2);
        assert(fds()==initial);
    }
    puts("PASS signal-only core withdrawal x8, manager exclusion and original exit x8, no pidfd, alternating fw4 lock, no stale renewal");
    assert(!close(lock) && !unlink("lock") && !unlink("firewall.json") && !chdir("/") && !rmdir(root));
    return 0;
    stat_checks();''')
assert s.count('static void probe(')==1
P('scratch/pending.c').write_text(s)
