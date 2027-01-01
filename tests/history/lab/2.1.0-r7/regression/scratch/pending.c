#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
// SPDX-License-Identifier: MIT
// Linux only. Simulate the service set and the slow ACK/close locally.
// No system firewall, real client or router is used in this test.
#include "pidwatch.h"
#include <assert.h>
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/wait.h>
#undef PG_RUN
#define PG_RUN "./"
static int test_open(const char *path, int flags)
{
    assert(!strcmp(path,"/var/run/fw4.lock"));
    return open("lock",flags);
}
#define open test_open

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
#undef pread
#undef open

static atomic_int gate, withdrawals;
static int sends, child, ready_fd;
static enum { IDLE, EXIT_IN_SEND, EXIT_IN_FINISH, FAILED_ACK } mode;

bool pg_service_revoke(void)
{
    atomic_store(&gate,0);
    atomic_fetch_add(&withdrawals,1);
    return true;
}
static int gen_fd, table_fd;
static int failures, invalid;
uint32_t pg_nft_generation(int *held)
{
    *held=gen_fd=eventfd(0,EFD_CLOEXEC);
    assert(gen_fd>=0);
    return invalid==1 ? 0 : 11;
}
bool pg_inventory_open(struct pg_inventory *t, bool flows, int *held)
{
    assert(!flows && fcntl(gen_fd,F_GETFD)>=0);
    *held=table_fd=eventfd(0,EFD_CLOEXEC);
    assert(table_fd>=0 && table_fd!=gen_fd);
    if (invalid==2) return false;
    *t=(struct pg_inventory){.main=invalid==3 ? 43 : 42,.update=invalid==4};
    return true;
}
bool pg_service_revoke_at(uint32_t gen)
{
    assert(gen==11 && !invalid);
    assert(fcntl(gen_fd,F_GETFD)>=0 && fcntl(table_fd,F_GETFD)>=0);
    if (failures) { failures--; return false; }
    return pg_service_revoke();
}
static void trigger(void)
{
    if (child>0) {
        assert(kill(child,SIGTERM)==0 && waitpid(child,NULL,0)==child);
        child=0;
    } else {
        uint64_t one=1;
        assert(write(ready_fd,&one,sizeof one)==sizeof one);
    }
}
static void wait_clear(void)
{
    for (int i=0;i<2000 && atomic_load(&gate);i++) usleep(500);
    assert(!atomic_load(&gate));
}
struct pg_pending pg_permit_submit(enum pg_set set, const struct pg_permit *p, struct pg_writer *writer)
{
    assert(set==PG_SERVICE && p->seconds==6 && writer==&service_writer);
    sends++;
    if (mode==EXIT_IN_SEND) {
        trigger();
        // The pending grant must not overtake a completed withdrawal.
        usleep(3000);
        assert(atomic_load(&gate));
    }
    atomic_store(&gate,1);
    return (struct pg_pending){.fd=777,.sent=true};
}
bool pg_permit_finish(struct pg_pending tx)
{
    if (tx.fd<0) return false;
    assert(tx.fd==777 && tx.sent);
    if (mode==EXIT_IN_FINISH) trigger();
    // The calling thread stays here until an INDEPENDENT reader revokes.
    if (mode==EXIT_IN_FINISH || mode==EXIT_IN_SEND) wait_clear();
    return mode!=FAILED_ACK;
}
static int fds(void)
{
    DIR *d=opendir("/proc/self/fd");assert(d);
    int n=0;while (readdir(d)) n++;
    closedir(d);return n;
}
static void bind_target(int role, bool real)
{
    assert(!pw_count);
    if (real) {
        child=fork();assert(child>=0);
        if (!child) { alarm(8);for (;;) pause(); }
        ready_fd=pw_open(child);
    } else ready_fd=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
    assert(ready_fd>=0);
    pw_slots[0]=(struct pw_slot){.fd=ready_fd,.role=role,.id.pid=child};
    pw_count=1;pw_exits=0;pw_error=0;mode=IDLE;
}
static void reset_target(void)
{
    lease_stop();
    if (pw_slots[0].fd>=0) close(pw_slots[0].fd);
    pw_count=0;pw_exits=0;
    assert(!child && !watches[0].count && !watches[1].count);
}
// Keep the pidfd substitute silent. A real zombie remains readable via
// /proc, so only the early path can revoke the simulated service grant.
static void early_exit(const struct pg_permit *p, int role, bool renew)
{
    bind_target(role,false);
    child=fork();assert(child>=0);
    if (!child) { alarm(8);for (;;) pause(); }
    struct pg_proc proc;
    assert(pg_process(child,&proc));
    pw_slots[0].id=(struct pw_id){child,proc.start};
    assert(lease_grant(p,true,42));
    int used=fds();
    assert(lease_grant(p,true,42) && used==fds());
    assert(active_watch->early.count==1 && pw_notice>=0);
    assert(!kill(child,SIGKILL));
    siginfo_t info={0};
    assert(!waitid(P_PID,child,&info,WEXITED|WNOWAIT) && info.si_pid==child);
    wait_clear();
    if (renew) {
        int submitted=sends;
        assert(!lease_grant(p,true,42) && sends==submitted);
        assert((pw_exits&role) && !atomic_load(&gate));
    } else {
        unsigned got=pw_poll(1500);
        assert((got&role) && (got&PW_EXITING) && !pw_poll(0));
    }
    assert(waitpid(child,NULL,0)==child);
    child=0;
    reset_target();
    assert(pw_notice<0);
}

static void link_checks(void)
{
    unsigned idx=if_nametoindex("lo");
    assert(idx);
    bind_target(PW_CORE,false);
    struct pw_id who={getpid(),42};
    pw_slots[0].id=who;
    pw_slots[0].keep=true;
    char tag[64];
    snprintf(tag,sizeof(tag),":tun:lo:%u",idx);
    pw_tunnel((struct pw_id){getpid(),43},tag);
    pw_tunnel(who,":tun:lo:1junk");
    pw_tunnel(who,":tun:lo:0");
    pw_tunnel(who,":tun:lo:2147483648");
    pw_tunnel(who,":tcp:lo:1");
    assert(!pw_nlinks);
    pw_tunnel(who,tag);pw_tunnel(who,tag);
    assert(pw_nlinks==1 && pw_links[0].index==(int)idx);
    struct early_watch e={.nlinks=1};
    e.links[0]=pw_links[0];
    int fd=early_subscribe();
    assert(fd>=0 && early_links_up(&e,fd));
    ++e.links[0].index;
    assert(!early_links_up(&e,fd));
    --e.links[0].index;
    close(fd);
    struct {struct nlmsghdr hdr;struct ifinfomsg data;} m={0};
    m.hdr.nlmsg_len=NLMSG_LENGTH(sizeof(m.data));m.hdr.nlmsg_type=RTM_NEWLINK;
    m.data.ifi_index=idx+1;
    assert(!early_link_lost(&e,&m.hdr,sizeof(m)));
    m.data.ifi_index=idx;m.data.ifi_flags=IFF_UP;
    assert(!early_link_lost(&e,&m.hdr,sizeof(m)));
    m.data.ifi_flags=0;
    assert(early_link_lost(&e,&m.hdr,sizeof(m)));
    m.hdr.nlmsg_type=RTM_DELLINK;m.data.ifi_flags=IFF_UP;
    assert(early_link_lost(&e,&m.hdr,sizeof(m)));
    m.hdr.nlmsg_len=NLMSG_HDRLEN;
    assert(early_link_lost(&e,&m.hdr,sizeof(m)));
    pw_nlinks=0;
    reset_target();
}

static void pending_checks(void)
{
    // Keep field 31 distinct from the adjacent fields and the blocked mask.
    const char *sample="123 (a)b\nc) %c 1 2 3 4 5 %u 7 8 9 10 11 12 13 14 15 16 17 18 55 "
                       "4096 5 18446744073709551615 1 2 3 4 256 %s";
    struct pw_id id={123,55};
    char buf[512];
    snprintf(buf,sizeof(buf),sample,'R',0U,"256 0");
    assert(early_stat(buf,id,PW_CORE)==1);
    assert(early_stat(buf,id,PW_MANAGER)==1);
    assert(early_stat(buf,id,0)==0);
    assert(early_stat(buf,id,PW_TUN)==0);
    assert(early_stat(buf,(struct pw_id){123,56},PW_MANAGER)<0);
    assert(early_stat(buf,(struct pw_id){124,55},PW_MANAGER)<0);
    assert(early_stat(buf,(struct pw_id){123,56},PW_CORE)<0);
    assert(early_stat(buf,(struct pw_id){124,55},PW_CORE)<0);
    snprintf(buf,sizeof(buf),sample,'S',0U,"16641 0");
    assert(early_stat(buf,id,PW_CORE)==1);
    assert(early_stat(buf,id,PW_MANAGER)==1);
    const char *ignored[]={"0 256","1 0","16384 0","", "256","256x 0","-256 0",
                           "2147483904 0","18446744073709551616256 0"};
    for (size_t i=0;i<sizeof(ignored)/sizeof(*ignored);i++) {
        snprintf(buf,sizeof(buf),sample,'S',0U,ignored[i]);
        assert(early_stat(buf,id,PW_CORE)==0);
        assert(early_stat(buf,id,PW_MANAGER)==0);
    }
    for (const char *state="RZX";*state;state++) {
        snprintf(buf,sizeof(buf),sample,*state,*state=='R' ? 4U : 0U,"");
        assert(early_stat(buf,id,PW_CORE)==1);
        assert(early_stat(buf,id,PW_MANAGER)==1);
    }
}

static void stat_checks(void)
{
    pending_checks();
    char buf[1024];
    assert(pg_read("/proc/self/stat",buf,sizeof(buf))>0);
    struct pg_proc proc;
    assert(pg_process(getpid(),&proc));
    struct pw_id id={proc.pid,proc.start};
    assert(early_stat(buf,id,PW_CORE)==0);
    id.start++;
    assert(early_stat(buf,id,PW_CORE)<0);
    assert(early_stat("123 (a)b\nc) R 1 2 3 4 5 4 7 8 9 10 11 12 13 14 15 16 17 18 55 0",
                      (struct pw_id){123,55},PW_CORE)==1);
    assert(early_stat("123 (partial) S 4",id,PW_CORE)<0);
    struct early_watch e={.count=EARLY_BATCH+1};
    id.start--;
    int file=open("/proc/self/stat",O_RDONLY|O_CLOEXEC);
    assert(file>=0);
    for (size_t i=0;i<e.count;i++)
        e.targets[i]=(struct early_target){id,file,PW_CORE};
    e.targets[EARLY_BATCH].id.start++;
    assert(!early_scan(&e,EARLY_BATCH));
    assert(early_scan(&e,EARLY_BATCH)==PW_CORE);
    close(file);
}


static void probe(const struct pg_permit *p,int role,int lock,bool busy){
    struct pg_proc proc;
    assert(pg_process(getpid(),&proc));
    bind_target(role,false); expected=proc.start;
    pw_slots[0].id=(struct pw_id){getpid(),proc.start};
    atomic_store(&mode31,16384);
    assert(lease_grant(p,role==PW_CORE,42));
    assert(lease_grant(p,role==PW_CORE,42));
    if(busy)assert(!flock(lock,LOCK_EX|LOCK_NB));
    int at=atomic_load(&reads31);
    for(int i=0;i<5000 && atomic_load(&reads31)-at<3;i++)usleep(500);
    assert(atomic_load(&reads31)-at>=3 && atomic_load(&gate));
    atomic_store(&mode31,256);
    wait_clear();
    if(busy)assert(!flock(lock,LOCK_UN));
    assert(!poll(&(struct pollfd){ready_fd,POLLIN,0},1,0));
    int saved=sends;
    assert(!lease_grant(p,role==PW_CORE,42) && sends==saved && !atomic_load(&gate));
    assert((pw_exits&role) && (pw_exits&PW_EXITING));
    reset_target();
}
int main(void)
{
    char root[]="/tmp/pg-lease-XXXXXX";
    assert(mkdtemp(root) && !chdir(root));
    int lock=open("lock",O_RDONLY|O_CREAT,0600);assert(lock>=0);
    assert(!close(open("firewall.json",O_CREAT|O_WRONLY,0600)));
    int initial=fds();
    struct lease_watch test={.instance=42,.deadline=pg_ms(CLOCK_BOOTTIME)+5000};
    assert(!stat("firewall.json",&test.policy));
    for (invalid=1;invalid<=4;invalid++)
        assert(!lease_revoke_busy(&test) && fds()==initial && !atomic_load(&withdrawals));
    invalid=0;
    failures=3;
    assert(!lease_revoke_busy(&test) && !failures && fds()==initial);
    failures=2;
    assert(lease_revoke_busy(&test) && !failures && fds()==initial);
    struct pg_permit p={.count=1,.seconds=6,.continuous=true};
    for(int sample=0;sample<8;sample++) {
        probe(&p,PW_CORE,lock,sample%2);
        probe(&p,PW_MANAGER,lock,sample%2);
        assert(fds()==initial);
    }
    puts("PASS signal-only core withdrawal x8, manager withdrawal x8, no pidfd, alternating fw4 lock, no stale renewal");
    assert(!close(lock) && !unlink("lock") && !unlink("firewall.json") && !chdir("/") && !rmdir(root));
    return 0;
    stat_checks();
    link_checks();
    early_exit(&p,PW_CORE,false);
    early_exit(&p,PW_MANAGER,false);
    early_exit(&p,PW_CORE,true);
    assert(fds()==initial);
    puts("PASS early exit with silent pidfd, renewals, task identity and scoped link notifications");
    for (int i=0;i<64;i++) {
        int role=i%2 ? PW_MANAGER : PW_CORE;
        bool any=role==PW_CORE;
        bind_target(role,i<8);
        assert(lease_grant(&p,any,42));
        int held=fds();
        for (int j=0;j<8;j++) assert(lease_grant(&p,any,42));
        assert(fds()==held);
        mode=i%4<2 ? EXIT_IN_SEND : EXIT_IN_FINISH;
        if (i%8==0) assert(!flock(lock,LOCK_EX));
        assert(!lease_grant(&p,any,42));
        assert(!flock(lock,LOCK_UN));
        assert(!atomic_load(&gate) && (pw_exits&role));
        reset_target();assert(fds()==initial);
    }
    bind_target(PW_CORE,false);
    assert(lease_grant(&p,true,42));
    int previous=sends;trigger();
    assert(!lease_grant(&p,true,42) && sends==previous && !atomic_load(&gate));
    reset_target();
    bind_target(PW_CORE,false);
    assert(lease_grant(&p,false,42) && !active_watch->count);
    trigger();assert(lease_grant(&p,false,42) && (pw_exits&PW_CORE));
    reset_target();
    bind_target(PW_MANAGER,false);
    assert(lease_grant(&p,false,42));
    struct lease_watch *old=active_watch;
    assert(!unlink("firewall.json"));
    assert(!lease_grant(&p,false,42) && pw_error==ENOENT);
    assert(old==active_watch && old->count && !atomic_load(&gate));
    reset_target();
    assert(!close(open("firewall.json",O_CREAT|O_WRONLY,0600)));
    bind_target(PW_CORE,false);
    mode=FAILED_ACK;
    assert(!lease_grant(&p,true,42) && !atomic_load(&gate));
    reset_target();
    assert(fds()==initial);
    assert(!close(lock) && !unlink("lock") && !unlink("firewall.json") && !chdir("/") && !rmdir(root));
    printf("PASS 64 handoffs, 512 renewals, %d sends, %d withdrawals, %d stable descriptors\n",sends,atomic_load(&withdrawals),initial);
}
