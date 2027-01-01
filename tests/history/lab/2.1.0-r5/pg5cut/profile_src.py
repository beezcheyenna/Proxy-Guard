if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
def instrument(dst,mode):
 assert mode in ('profile','quick','paired','prio','balanced','tick','adaptive')
 source=dst/'observe.c'
 s=source.read_text()
 s=s.replace('#include "lease-watch.h"',r'''#include <sys/resource.h>
#include <sys/syscall.h>
#include <signal.h>
#include <time.h>
#include "qa-time.h"
_Thread_local struct qatrace qt;
static void record_trace(void) {
 int fd=open("/mnt/out/steps.tsv",O_CREAT|O_WRONLY|O_APPEND|O_CLOEXEC|O_NOFOLLOW,0600);
 if(fd<0)return;
 char line[700];
 int n=snprintf(line,sizeof line,"%ld %ld %d %d %d %d %d %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld\n",
 (long)getpid(),(long)syscall(SYS_gettid),qt.reason,qt.busy,qt.urgent,qt.ok,qt.nsend,
 qt.prev0,qt.prev1,qt.poll0,qt.requested,qt.poll1,qt.status0,qt.status1,
 qt.trigger,qt.mutex,qt.unlock,qt.locked,qt.send0,qt.send1,qt.ack,qt.done,qt.last_scan,qt.since,qt.sched);
 if(n>0 && (size_t)n<sizeof line){ssize_t r=write(fd,line,n);(void)r;}
 close(fd);
}
#include "lease-watch.h"''')
 source.write_text(s)
 (dst/'qa-time.h').write_text(r'''#include <errno.h>
#include <time.h>
struct qatrace {
 int reason,busy,urgent,ok,nsend;
 long long prev0,prev1,poll0,requested,poll1,status0,status1,trigger,mutex,unlock,locked,send0,send1,ack,done,last_scan,since,sched;
};
extern _Thread_local struct qatrace qt;
static inline long long tick(void){
 struct timespec t;
 int tmp=errno;
 clock_gettime(CLOCK_MONOTONIC,&t);
 errno=tmp;
 return 1000000000LL*t.tv_sec+t.tv_nsec;
}
''')
 def edit(s,a,b):
  assert s.count(a)==1,a
  return s.replace(a,b)
 f=dst/'lease-early.h'
 s=f.read_text()
 if mode in ('quick','paired','balanced','adaptive'):
  s=edit(s,"    return (flags&0x00000004UL) || state=='Z' || state=='X';",r"""    if ((flags&0x00000004UL) || state=='Z' || state=='X') return 1;
    // QA only: count an irrevocable kernel SIGKILL pending on this leader.
    // The *mandatory* pid/start time check above stays in force.
    p=end;
    for(int field=23;field<=31;field++){
        if(!p || *p!=' ' || !p[1]) return 0;
        p++;
        if(field==31){
            unsigned long mask=strtoul(p,&end,10);
            if(end!=p && *end==' ' && (mask & (1UL<<(SIGKILL-1)))) {
                qt.urgent=1; return 1;
            }
        }
        p=strchr(p,' ');
    }
    return 0;""")
 if mode in ('tick','balanced'):
  s=edit(s,'EARLY_MS=10','EARLY_MS=5')
 f.write_text(s)
 f=dst/'lease-watch.h'; s=f.read_text()
 s=edit(s,'        int n=poll(w->events,w->count+link,until>now ? (int)(until-now) : 0);',r'''        qt.prev0=qt.poll0;qt.prev1=qt.poll1;
        qt.poll0=tick();qt.requested=(until>now ? until-now : 0)*1000000LL;
        int n=poll(w->events,w->count+link,until>now ? (int)(until-now) : 0);
        qt.poll1=tick();''')
 s=edit(s,'            unsigned bits=early_scan(e,EARLY_BATCH);', '''            qt.last_scan=qt.status1;qt.status0=tick();
            unsigned bits=early_scan(e,EARLY_BATCH);
            qt.status1=tick();''')
 s=edit(s,'    unsigned reason=lease_reason(w);', '''    qt.since=tick();
    '''+('qt.sched=setpriority(PRIO_PROCESS,0,-5);' if mode in ('prio','paired') else '')+'''
    unsigned reason=lease_reason(w);
    qt.trigger=tick(); qt.reason=reason;''')
 s=edit(s, '    w->tripped=true;','    qt.mutex=tick(); w->tripped=true;')
 s=edit(s,'    int fd=open("/var/run/fw4.lock",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);', '''    qt.unlock=tick();
    int fd=open("/var/run/fw4.lock",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);''')
 s=edit(s,'        if (lease_current(w)) pg_service_revoke();','        qt.locked=tick(); if (lease_current(w)) pg_service_revoke();')
 s=edit(s,'        lease_revoke_busy(w);','        qt.locked=tick();qt.busy=1; lease_revoke_busy(w);')
 s=edit(s,'    close(fd);\n    return NULL;','    qt.done=tick(); close(fd); record_trace();\n    return NULL;')
 f.write_text(s)
 f=dst/'permit.c';s=f.read_text()
 s=edit(s,'#include "pg.h"','#include "pg.h"\n#include "qa-time.h"')
 s=edit(s,'    tx.sent=now>=0 &&','    if(qt.reason){qt.send0=tick();qt.nsend++;}\n    tx.sent=now>=0 &&')
 s=edit(s,'(ssize_t)b->used;\n    return tx;', '(ssize_t)b->used;\n    if(qt.reason)qt.send1=tick();\n    return tx;')
 s=edit(s,'    bool ok=tx.sent && confirmed(tx.fd,tx.base,tx.last,tx.until);','    bool ok=tx.sent && confirmed(tx.fd,tx.base,tx.last,tx.until);\n    if(qt.reason){qt.ack=tick();qt.ok=ok;}')
 f.write_text(s)
