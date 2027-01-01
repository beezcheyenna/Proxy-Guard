// SPDX-License-Identifier: MIT
// Private to the single-threaded fast watcher. Only observe the identities
// selected for TCP/UDP by services.uc. A DNS-only listener is never a target.
#ifndef PG_PIDWATCH_H
#define PG_PIDWATCH_H
#include "pg.h"
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <unistd.h>

enum { PW_CORE=1, PW_MANAGER=2, PW_TUN=4, PW_EXITING=8, PW_MAX=128 };
struct pw_id { pid_t pid; unsigned long long start; };
struct pw_slot { struct pw_id id; int fd, role; bool keep; };
static struct pw_slot pw_slots[PW_MAX];
static size_t pw_count;
static struct pw_id pw_manager, pw_previous;
static int pw_error;
static unsigned pw_exits;
static int pw_notice=-1; // main thread only, owned by the active lease
struct pw_link { char name[IFNAMSIZ]; int index; };
static struct pw_link pw_links[PG_IFACES];
static size_t pw_nlinks;

// services.uc adds this suffix only after verifying IFF_UP, the core's
// fdinfo and the device index. Never take an interface from a DNS check.
static void pw_tunnel(struct pw_id id, const char *suffix)
{
    if (strncmp(suffix,":tun:",5) || pw_nlinks==PG_IFACES) return;
    const char *name=suffix+5, *sep=strchr(name,':');
    if (!sep || sep==name || sep-name>=IFNAMSIZ || memchr(name,',',sep-name)) return;
    int index=0;
    const char *p=sep+1;
    while (*p>='0' && *p<='9') {
        int digit=*p++-'0';
        if (index>(INT_MAX-digit)/10) return;
        index=index*10+digit;
    }
    if (!index || (*p && *p!=',')) return;
    for (size_t i=0;i<pw_nlinks;i++) if (pw_links[i].index==index) return;
    for (size_t i=0;i<pw_count;i++) {
        const struct pw_slot *s=&pw_slots[i];
        if (s->keep && s->role==PW_CORE && s->id.pid==id.pid && s->id.start==id.start) {
            struct pw_link link={.index=index};
            memcpy(link.name,name,sep-name);
            pw_links[pw_nlinks++]=link;
            return;
        }
    }
}

// A lease worker owns a single-use eventfd. Only the main thread reads
// it. A notification survives a busy watcher and the slot handoff.
static unsigned pw_take_notice(int fd)
{
    uint64_t value;
    if (fd<0) return 0;
    ssize_t n;
    do n=read(fd,&value,sizeof(value)); while (n<0 && errno==EINTR);
    return n==sizeof(value) ? (unsigned)value : 0;
}

static bool pw_same(struct pw_id a, struct pw_id b)
{
    return a.pid==b.pid && a.start==b.start;
}

static bool pw_live(struct pw_id id)
{
    struct pg_proc p;
    return pg_process(id.pid,&p) && p.start==id.start;
}

static int pw_open(pid_t pid)
{
#ifdef SYS_pidfd_open
    return syscall(SYS_pidfd_open,pid,0);
#else
    (void)pid;
    errno=ENOSYS;
    return -1;
#endif
}

// Only the long-lived top-level script qualifies. Exclude a short-lived
// duplicate checking its lock, forked shells, and init/cron commands.
static const char *pw_script(const char *name)
{
    if (!strcmp(name,"passwall") || !strcmp(name,"smartdns")) return "/usr/share/passwall/monitor.sh";
    if (!strcmp(name,"passwall2")) return "/usr/share/passwall2/monitor.sh";
    if (!strcmp(name,"openclash")) return "/usr/share/openclash/openclash_watchdog.sh";
    return NULL;
}

static bool pw_shell(const char *cmd)
{
    return !strcmp(cmd,"/bin/sh") || !strcmp(cmd,"/bin/ash") || !strcmp(cmd,"/bin/bash");
}

static void pw_script_pid(const char *path, pid_t pid, const char *cmd, size_t n)
{
    if (!path || !pw_shell(cmd)) return;
    size_t off=strlen(cmd)+1;
    if (off>=n || strcmp(cmd+off,path) || off+strlen(path)+1!=n) return;
    struct pg_proc p;
    if (!pg_process(pid,&p) || p.parent!=1) return;
    // If an extra copy is just starting, keep the older instance.
    if (!pw_manager.pid || p.start<pw_manager.start) pw_manager=(struct pw_id){pid,p.start};
}

static void pw_track(struct pw_id id, int role)
{
    struct pw_slot *s=NULL;
    for (size_t i=0;i<pw_count;i++) {
        if (!pw_same(id,pw_slots[i].id)) continue;
        s=&pw_slots[i];
        if (s->keep) return;
        s->keep=true;
        if (s->fd>=0) return;
        break;
    }
    if (!s) {
        if (pw_count==PW_MAX) { pw_error=E2BIG; return; }
        s=&pw_slots[pw_count++];
        *s=(struct pw_slot){id,-1,role,true};
    }
    s->fd=pw_open(id.pid);
    int err=errno;
    // Check again after opening: a recycled numeric PID must not rebind a
    // previously validated listener or an old permission to a replacement.
    if (!pw_live(id) || (s->fd<0 && err==ESRCH)) {
        pw_exits|=role;
        s->keep=false;
    } else if (s->fd<0) pw_error=err;
}

static void pw_core(const char *client, struct pw_id id)
{
    for (size_t i=0;i<pw_count;i++)
        if (pw_slots[i].keep && pw_same(id,pw_slots[i].id)) return;
    // A legacy PassWall identity is inferred from command-line flags.
    // Never promote its DNS helper to a proxy core.
    char path[64],exe[PATH_MAX];
    snprintf(path,sizeof(path),"/proc/%d/exe",id.pid);
    ssize_t n=readlink(path,exe,sizeof(exe)-1);
    if (n<0 || (size_t)n==sizeof(exe)-1) {
        int error=n<0 ? errno : ENAMETOOLONG;
        if (!pw_live(id)) pw_exits|=PW_CORE;
        else pw_error=error;
        return;
    }
    exe[n]=0;
    // A running core can outlive an atomic package update. Linux appends
    // this exact suffix to its unlinked executable. Only use it for exit
    // observation, never to approve a listener or an executable on disk.
    static const char deleted[]=" (deleted)";
    size_t suffix=sizeof(deleted)-1;
    if ((size_t)n>suffix && !memcmp(exe+n-suffix,deleted,suffix)) {
        struct stat st;
        if (stat(path,&st)==0 && S_ISREG(st.st_mode) && !st.st_nlink)
            exe[n-suffix]=0;
    }
    const char *base=strrchr(exe,'/');
    if (!base) return;
    base++;
    static const char *const cores[]={"xray","sing-box","mihomo","mihomo-meta","mihomo-alpha",
                                      "clash_meta","hysteria","naive","sslocal",NULL};
    for (int i=0;cores[i];i++) if (!strcmp(base,cores[i])) {
        pw_track(id,PW_CORE);
        // Only the verified core's direct, init-managed wrapper qualifies.
        if (!strcmp(client,"nikki") || !strcmp(client,"homeproxy")) {
            struct pg_proc child,p;
            if (!pg_process(id.pid,&child) || child.start!=id.start || child.parent<=1 ||
                !pg_process(child.parent,&p) || p.parent!=1) return;
            char cmd[1024];
            snprintf(path,sizeof(path),"/proc/%d/cmdline",p.pid);
            ssize_t len=pg_read(path,cmd,sizeof(cmd));
            if (len<=0) return;
            if (!strcmp(client,"homeproxy")) {
                // Match an argument pair, never a substring of a mount path.
                static const char name[]="\0-n\0sing-box-c\0";
                if (!strcmp(cmd,"/sbin/ujail") && memmem(cmd,len,name,sizeof(name)-1))
                    pw_manager=(struct pw_id){p.pid,p.start};
                return;
            }
            if (!pw_shell(cmd)) return;
            size_t off=strlen(cmd)+1;
            static const char prefix[]="-c\0/usr/bin/mihomo -d /etc/nikki/run ";
            if ((size_t)len>=off+sizeof(prefix)-1 && !memcmp(cmd+off,prefix,sizeof(prefix)-1))
                pw_manager=(struct pw_id){p.pid,p.start};
        }
        return;
    }
}

static void pw_bind_ids(const char *client, const char *text)
{
    // Both legacy /proc/PID/cmdline:START and listener/TUN identities.
    while (text && *text) {
        int pid,pos=0;
        unsigned long long start;
        if ((sscanf(text,"/proc/%d:%llu%n",&pid,&start,&pos)==2 ||
             sscanf(text,"/proc/%d/cmdline:%llu%n",&pid,&start,&pos)==2) &&
            pid>1 && start && (!text[pos] || text[pos]==':' || text[pos]==','))
        {
            struct pw_id id={pid,start};
            pw_core(client,id);
            pw_tunnel(id,text+pos);
        }
        text=strchr(text,',');
        if (text) text++;
    }
}

static unsigned pw_poll(int ms)
{
    struct pollfd fds[PW_MAX+1];
    for (size_t i=0;i<pw_count;i++)
        fds[i]=(struct pollfd){pw_slots[i].fd,POLLIN,0};
    fds[pw_count]=(struct pollfd){pw_notice,POLLIN,0};
    int n=poll(fds,pw_count+(pw_notice>=0),pw_exits ? 0 : ms);
    if (n>0 && (fds[pw_count].revents&POLLIN)) pw_exits|=pw_take_notice(pw_notice);
    if (n<0 && errno!=EINTR) pw_error=errno;
    if (n>0) for (size_t i=0;i<pw_count;i++) {
        struct pw_slot *s=&pw_slots[i];
        if (!fds[i].revents) continue;
        if (fds[i].revents & (POLLIN|POLLHUP)) {
            pw_exits|=s->role;
            s->id.pid=0; // consume once, including an exit during a scan
        } else pw_error=EIO;
        close(s->fd);
        s->fd=-1;
    }
    unsigned exits=pw_exits;
    pw_exits=0;
    return exits;
}

static unsigned pw_sync(const char *client, const char *tcp, const char *udp)
{
    pw_error=0;
    pw_nlinks=0;
    unsigned exits=pw_poll(0);
    for (size_t i=0;i<pw_count;i++) pw_slots[i].keep=false;
    if (client) {
        pw_bind_ids(client,tcp);
        pw_bind_ids(client,udp);
        if (pw_manager.pid && pw_same(pw_previous,pw_manager)) pw_track(pw_manager,PW_MANAGER);
    }
    pw_previous=client ? pw_manager : (struct pw_id){0};
    pw_manager=(struct pw_id){0};
    exits|=pw_poll(0);
    size_t used=0;
    for (size_t i=0;i<pw_count;i++) {
        struct pw_slot s=pw_slots[i];
        if (s.keep && s.id.pid) pw_slots[used++]=s;
        else {
            if (s.fd>=0) close(s.fd);
            if (client && s.id.pid && !pw_live(s.id)) exits|=s.role;
        }
    }
    pw_count=used;
    return client ? exits : 0;
}
#endif
