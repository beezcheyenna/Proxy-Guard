// SPDX-License-Identifier: MIT
#ifndef PG_LEASE_EARLY_H
#define PG_LEASE_EARLY_H
#include "pidwatch.h"
#include <fcntl.h>
#include <linux/rtnetlink.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

// Read only the verified leaders, and only while a service lease is
// active. Keep the proc files open across samples, never across grants.
// Limit work per wake on routers with many independent listeners.
enum { EARLY_MS=10, EARLY_BATCH=8 };
struct early_target { struct pw_id id; int fd, role; };
struct early_watch {
    struct early_target targets[PW_MAX];
    struct pw_link links[PG_IFACES];
    size_t count, cursor, nlinks;
};

// Linux /proc/PID/stat fields 9 (flags) and 22 (starttime). A comm may
// contain parentheses, spaces and newlines. PF_EXITING is a task flag,
// sufficient to withdraw a grant but never evidence of good health.
static int early_stat(const char *stat, struct pw_id id, int role)
{
    char *end;
    if (strtol(stat,&end,10)!=id.pid || end[0]!=' ' || end[1]!='(') return -1;
    const char *p=strrchr(end,')');
    if (!p || p[1]!=' ' || !p[2] || p[3]!=' ') return -1;
    char state=p[2];
    p+=4;
    unsigned long flags=0;
    for (int field=4;field<22;field++) {
        const char *space=strchr(p,' ');
        if (!space || space==p) return -1;
        if (field==9) {
            flags=strtoul(p,&end,10);
            if (end!=space) return -1;
        }
        p=space+1;
    }
    if (strtoull(p,&end,10)!=id.start || end==p || *end!=' ') return -1;
    if ((flags&0x00000004UL) || state=='Z' || state=='X') return 1;
    if (role!=PW_CORE && role!=PW_MANAGER) return 0;

    // The same stat sample can expose a pending SIGKILL in field 31
    // before a verified core or client supervisor starts exiting.
    // A missing or incomplete mask leaves the normal exit checks intact.
    p=end+1;
    for (int field=23;field<31;field++) {
        const char *space=strchr(p,' ');
        if (!space || space==p) return 0;
        p=space+1;
    }
    if (*p<'0' || *p>'9') return 0;
    unsigned long pending=strtoul(p,&end,10);
    return *end==' ' && pending<=0x7fffffffUL && (pending & (1UL<<(SIGKILL-1)));
}

static int early_read(const struct early_target *t)
{
    char buf[1024];
    ssize_t n;
    do n=pread(t->fd,buf,sizeof(buf)-1,0); while (n<0 && errno==EINTR);
    if (n<=0) return -1;
    buf[n]=0;
    return early_stat(buf,t->id,t->role);
}

static void early_add(struct early_watch *e, const struct pw_slot *s)
{
    if (s->id.pid<=1 || !s->id.start || e->count==PW_MAX) return;
    char path[64];
    snprintf(path,sizeof(path),"/proc/%d/stat",s->id.pid);
    int fd=openat(AT_FDCWD,path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd>=0) e->targets[e->count++]=(struct early_target){s->id,fd,s->role};
}

static unsigned early_scan(struct early_watch *e, size_t limit)
{
    unsigned result=0;
    for (size_t i=0;i<e->count && i<limit;i++) {
        const struct early_target *t=&e->targets[e->cursor];
        if (++e->cursor==e->count) e->cursor=0;
        int status=early_read(t);
        if (status) result|=t->role | (status>0 ? PW_EXITING : 0);
    }
    return result;
}

static int early_subscribe(void)
{
    int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_ROUTE);
    struct sockaddr_nl addr={.nl_family=AF_NETLINK,.nl_groups=RTMGRP_LINK};
    if (fd>=0 && bind(fd,(struct sockaddr *)&addr,sizeof(addr))) {
        close(fd);
        return -1;
    }
    return fd;
}

// Subscribe first, then check for changes since the service scan.
// Interface names alone cannot identify a deleted and recreated device.
static bool early_links_up(const struct early_watch *e, int fd)
{
    for (size_t i=0;i<e->nlinks;i++) {
        struct ifreq req={0};
        memcpy(req.ifr_name,e->links[i].name,IFNAMSIZ);
        if (ioctl(fd,SIOCGIFINDEX,&req) || req.ifr_ifindex!=e->links[i].index ||
            ioctl(fd,SIOCGIFFLAGS,&req) || !(req.ifr_flags&IFF_UP)) return false;
    }
    return true;
}

static bool early_link_lost(const struct early_watch *e, const struct nlmsghdr *msg,
                            int length)
{
    for (;length>0 && NLMSG_OK(msg,(unsigned)length);msg=NLMSG_NEXT(msg,length)) {
        if (msg->nlmsg_type==NLMSG_OVERRUN || msg->nlmsg_type==NLMSG_ERROR) return true;
        if (msg->nlmsg_type!=RTM_NEWLINK && msg->nlmsg_type!=RTM_DELLINK) continue;
        if (msg->nlmsg_len<NLMSG_LENGTH(sizeof(struct ifinfomsg))) return true;
        const struct ifinfomsg *info=NLMSG_DATA(msg);
        if (msg->nlmsg_type==RTM_NEWLINK && (info->ifi_flags&IFF_UP)) continue;
        for (size_t i=0;i<e->nlinks;i++)
            if (info->ifi_index==e->links[i].index) return true;
    }
    return length!=0;
}

// Bound receive work per turn. Return to poll even during a link storm
// so that neither the pidfds nor the sampling deadline can be starved.
static bool early_link_event(const struct early_watch *e, int fd)
{
    union { struct nlmsghdr header; char data[8192]; } buf;
    struct sockaddr_nl from={0};
    socklen_t len=sizeof(from);
    ssize_t n=recvfrom(fd,buf.data,sizeof(buf.data),MSG_TRUNC,
                       (struct sockaddr *)&from,&len);
    if (n<0) return errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=EINTR;
    if (len<sizeof(from) || from.nl_family!=AF_NETLINK || from.nl_pid) return false;
    return !n || (size_t)n>sizeof(buf) || early_link_lost(e,&buf.header,(int)n);
}
#endif
