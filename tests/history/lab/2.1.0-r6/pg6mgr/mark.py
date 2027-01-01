if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys
dir=P(sys.argv[1]); src=dir/'package/src'
def rewrite(f,a,b):
 p=src/f
 s=p.read_text()
 assert s.count(a)==1,(f,a)
 p.write_text(s.replace(a,b))
(src/'clockpoint.h').write_text(r"""#include <time.h>
#include <sys/syscall.h>
struct sample_mgr {
 long long begin,prev,scan,seen,acquired,ready,start,finish,cpu0,cpu1;
 int flag,reason;
};
extern _Thread_local struct sample_mgr record_mgr;
static inline long long stamp_mgr(int clockid) {
 struct timespec t;
 if(clock_gettime(clockid,&t)) return -1;
 return t.tv_sec*1000000000LL+t.tv_nsec;
}
#define M_NOW stamp_mgr(CLOCK_MONOTONIC)
#define M_CPU stamp_mgr(CLOCK_THREAD_CPUTIME_ID)
""")
rewrite('observe.c','#include "pg.h"','#include "pg.h"\n#include "clockpoint.h"\n_Thread_local struct sample_mgr record_mgr;')
rewrite('permit.c','#include "pg.h"','#include "pg.h"\n#include "clockpoint.h"')
rewrite('lease-early.h','if ((flags&0x00000004UL) || state==\'Z\' || state==\'X\') return 1;',"""if ((flags&0x00000004UL) || state=='Z' || state=='X') {record_mgr.flag=1;return 1;}""")
rewrite('lease-early.h',"return *end==' ' && pending<=0x7fffffffUL && (pending & (1UL<<(SIGKILL-1)));","""int result=*end==' ' && pending<=0x7fffffffUL && (pending & (1UL<<(SIGKILL-1)));
    if (result) record_mgr.flag=2;
    return result;""")
rewrite('lease-watch.h','unsigned bits=early_scan(e,EARLY_BATCH);',"""record_mgr.prev=record_mgr.scan;record_mgr.scan=M_NOW;
            unsigned bits=early_scan(e,EARLY_BATCH);""")
rewrite('lease-watch.h','unsigned reason=lease_reason(w);',"""record_mgr.begin=M_NOW;
    unsigned reason=lease_reason(w);
    record_mgr.seen=M_NOW; record_mgr.reason=(int)reason;""")
rewrite('lease-watch.h','    w->tripped=true;',"""    record_mgr.acquired=M_NOW;
    w->tripped=true;""")
rewrite('lease-watch.h','    int fd=open("/var/run/fw4.lock"','    record_mgr.ready=M_NOW;\n    int fd=open("/var/run/fw4.lock"')
rewrite('permit.c','    tx.sent=now>=0 &&',"""    if (record_mgr.reason) {record_mgr.cpu0=M_CPU;record_mgr.start=M_NOW;}
    tx.sent=now>=0 &&""")
rewrite('permit.c','(ssize_t)b->used;\n    return tx;',"""(ssize_t)b->used;
    if (record_mgr.reason) {record_mgr.finish=M_NOW;record_mgr.cpu1=M_CPU;}
    return tx;""")
rewrite('lease-watch.h','    close(fd);\n    return NULL;',r"""    close(fd);
    if (!access("/.proxy-guard-test-root",F_OK) && !access("/etc/pgvm-fixture",F_OK)) {
        struct sample_mgr m=record_mgr;
        char tmp[640];long long done=M_NOW;
        int n=snprintf(tmp,sizeof(tmp),"%ld %d %d %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld\n",
            (long)syscall(SYS_gettid),m.reason,m.flag,m.begin,m.prev,m.scan,m.seen,m.acquired,m.ready,m.start,m.finish,m.cpu1-m.cpu0,done);
        int dst=open("/mnt/out/worker.tsv",O_CREAT|O_WRONLY|O_CLOEXEC|O_NOFOLLOW|O_APPEND,0600);
        if (dst>=0) {if(n>0 && n<(int)sizeof(tmp)) {ssize_t wr=write(dst,tmp,n);(void)wr;} close(dst);}
    }
    return NULL;""")
