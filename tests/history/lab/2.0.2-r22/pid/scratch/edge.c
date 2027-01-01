#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
// QA fixture. Targets are forked children of this program only.
#include "pidwatch.h"
#include <assert.h>
#include <signal.h>
#include <sys/wait.h>
static struct pw_id own_child(void) {
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        alarm(6);
        for (;;) pause();
    }
    struct pg_proc proc;
    assert(pg_process(pid,&proc) && proc.parent==getpid());
    return (struct pw_id){pid,proc.start};
}
static void finish(struct pw_id child) {
    struct pg_proc proc;
    assert(pg_process(child.pid,&proc) && proc.parent==getpid() && proc.start==child.start);
    assert(!kill(child.pid,SIGTERM));
    int s;assert(waitpid(child.pid,&s,0)==child.pid && WIFSIGNALED(s));
}
static void ids(struct pw_id child,char *out,size_t sz) {
    int n=snprintf(out,sz,"/proc/%d:%llu:tcp:1234,/proc/%d/cmdline:%llu",child.pid,child.start,child.pid,child.start);
    assert(n>0 && (size_t)n<sz);
}
int main(int argc,char **argv) {
    assert(argc==2);
    char a[144],b[144];
    if (!strcmp(argv[1],"exclude")) {
        struct pw_id proc=own_child();
        ids(proc,a,sizeof(a));
        assert(!pw_sync("passwall",a,a) && !pw_count && !pw_error);
        finish(proc);
        assert(!pw_poll(1) && !pw_sync("passwall",NULL,NULL));
        printf("PASS excluded regular executable %s\n",argv[0]);
        return 0;
    }
    assert(!strcmp(argv[1],"dual"));
    for (int i=0;i<24;i++) {
        struct pw_id tcp=own_child(),udp=own_child(),mgr=own_child();
        static const char shell[]="/bin/sh\0/usr/share/passwall/monitor.sh";
        assert(!strcmp(pw_script("passwall"),shell+8));
        pw_script_pid(pw_script("passwall"),mgr.pid,shell,sizeof(shell));
        assert(!pw_manager.pid);
        ids(tcp,a,sizeof(a));ids(udp,b,sizeof(b));
        pw_manager=mgr;
        assert(!pw_sync("passwall",a,b) && pw_count==2 && !pw_error);
        pw_manager=mgr;
        assert(!pw_sync("passwall",a,b) && pw_count==3 && !pw_error);
        if (i%3==0) {
            finish(mgr);finish(tcp);
            assert(pw_poll(1500)==(PW_MANAGER|PW_CORE));
            assert(!pw_poll(0));
            assert(!pw_sync("passwall",NULL,b) && pw_count==1);
            finish(udp);
            assert(pw_poll(1500)==PW_CORE);
        } else if (i%3==1) {
            assert(!pw_sync(NULL,NULL,NULL) && !pw_count);
            finish(udp);finish(tcp);finish(mgr);
            assert(!pw_poll(1));
        } else {
            pw_manager=mgr;
            assert(!pw_sync("passwall",a,a) && pw_count==2);
            finish(udp);
            assert(!pw_poll(1));
            finish(tcp);finish(mgr);
            assert(pw_poll(1500)==(PW_MANAGER|PW_CORE));
        }
        assert(!pw_sync(NULL,NULL,NULL) && !pw_count);
    }
    puts("PASS 24 multi-target cases, separate TCP and UDP, duplicate identities, simultaneous exits, detach and replacement");
}
