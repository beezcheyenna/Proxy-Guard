#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
// SPDX-License-Identifier: MIT
// Build with common.c and -D_GNU_SOURCE. Use a temporary binary named xray
// so that a real child, never a system service, is the only watched process.
#include <sys/syscall.h>
#ifdef PG_TEST_NO_PIDFD
#undef SYS_pidfd_open
#endif
#include "../package/src/pidwatch.h"
#include <assert.h>
#include <signal.h>
#include <sys/wait.h>
#include <fcntl.h>

int main(void)
{
    assert(!pw_sync(NULL,NULL,NULL));
    assert(!pw_poll(0));
    const char cmd[]="/bin/sh\0/usr/share/passwall/monitor.sh";
    assert(!strcmp(pw_script("passwall"),cmd+8));
    assert(!pw_script("nikki") && !pw_script("homeproxy"));
    pw_script_pid(pw_script("passwall2"),getpid(),cmd,sizeof(cmd));
    assert(!pw_manager.pid);
    for (int i=0;i<48;i++) {
        pid_t child=fork();
        assert(child>=0);
        if (!child) { alarm(4); for (;;) pause(); }
        struct pg_proc p;
        assert(pg_process(child,&p));
        char legacy[96],id[128];
        snprintf(legacy,sizeof(legacy),"/proc/%d/cmdline:%llu",child,p.start);
        snprintf(id,sizeof(id),"/proc/%d:%llu:tcp:1,/proc/%d:%llu:tun:qa:5",child,p.start,child,p.start);
        // DNS-only numeric port identities are ignored.
        assert(!pw_sync("passwall","1234,1235",NULL) && !pw_count);
        assert(!pw_sync("passwall",legacy,id) && pw_count==1);
        int fd=pw_slots[0].fd;
#ifdef PG_TEST_NO_PIDFD
        assert(fd<0 && pw_error==ENOSYS);
#else
        assert(fd>=0 && (fcntl(fd,F_GETFD)&FD_CLOEXEC));
#endif
        assert(!pw_sync("passwall",id,legacy) && pw_count==1 && pw_slots[0].fd==fd);
        assert(!pw_poll(0));
        assert(!kill(child,SIGKILL));
#ifndef PG_TEST_NO_PIDFD
        if (i%2) assert(pw_poll(1500)==PW_CORE);
#endif
        int status;
        assert(waitpid(child,&status,0)==child && WIFSIGNALED(status));
#ifdef PG_TEST_NO_PIDFD
        assert(pw_sync("passwall",NULL,NULL)==PW_CORE);
#else
        if (!(i%2)) assert(pw_poll(100)==PW_CORE);
        assert(!pw_poll(0));
        assert(!pw_sync("passwall",NULL,NULL));
#endif
        assert(!pw_count);
    }
    struct pg_proc me;
    assert(pg_process(getpid(),&me));
    char wrong[96];
    snprintf(wrong,sizeof(wrong),"/proc/%d:%llu",getpid(),me.start+1);
    assert(pw_sync("passwall",wrong,NULL)==PW_CORE && !pw_count);
    pw_manager=(struct pw_id){getpid(),me.start};
    assert(!pw_sync("openclash",NULL,NULL) && !pw_count);
    pw_manager=(struct pw_id){getpid(),me.start};
    assert(!pw_sync("openclash",NULL,NULL) && pw_count==1 && pw_slots[0].role==PW_MANAGER);
    assert(!pw_sync(NULL,NULL,NULL) && !pw_count);
    puts("PASS 48 lifecycles, deduplication, same identity, stale PID, manager and detach");
}

