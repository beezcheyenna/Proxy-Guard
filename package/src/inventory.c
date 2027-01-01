// SPDX-License-Identifier: MIT
// Read only the three managed table handles and the system flowtable flag.
// Expensive policy/rule parsing remains with libnftables. A malformed,
// interrupted or unsupported dump always falls back to the full JSON query.
#include "pg.h"
#include <arpa/inet.h>
#include <endian.h>
#include <errno.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static bool entry(struct pg_inventory *v, const struct nlmsghdr *n, bool flow)
{
    const unsigned op = flow ? NFT_MSG_NEWFLOWTABLE : NFT_MSG_NEWTABLE;
    if (n->nlmsg_type != ((NFNL_SUBSYS_NFTABLES << 8) | op) ||
        n->nlmsg_len < NLMSG_LENGTH(sizeof(struct nfgenmsg))) return false;
    const struct nfgenmsg *f = NLMSG_DATA(n);
    size_t size = NLMSG_PAYLOAD(n,sizeof(*f));
    const unsigned char *ptr = (const unsigned char *)f + NLMSG_ALIGN(sizeof(*f));
    const char *name = NULL;
    uint64_t handle = 0;
    while (size >= NLA_HDRLEN) {
        const struct nlattr *a = (const void *)ptr;
        unsigned id = a->nla_type & NLA_TYPE_MASK;
        if (a->nla_len < NLA_HDRLEN || (size_t)NLA_ALIGN(a->nla_len) > size) return false;
        size_t len = a->nla_len - NLA_HDRLEN;
        const void *data = ptr + NLA_HDRLEN;
        if (id == (unsigned)(flow ? NFTA_FLOWTABLE_NAME : NFTA_TABLE_NAME)) {
            if (name || len < 2 || memchr(data,0,len) != ptr + a->nla_len - 1) return false;
            name = data;
        } else if (!flow && id == NFTA_TABLE_HANDLE) {
            if (handle || len != sizeof(handle)) return false;
            memcpy(&handle,data,sizeof(handle));
            handle = be64toh(handle);
        }
        ptr += NLA_ALIGN(a->nla_len);
        size -= NLA_ALIGN(a->nla_len);
    }
    if (!name || size) return false;
    if (flow) v->offload = true;
    else if (f->nfgen_family == NFPROTO_INET) {
        if (!strcmp(name,"proxy_guard_update")) v->update = true;
        else if (!strcmp(name,"proxy_guard") || !strcmp(name,"proxy_guard_path")) {
            uint64_t *slot = !strcmp(name,"proxy_guard") ? &v->main : &v->path;
            if (*slot || !handle || handle > 9007199254740991ULL) return false;
            *slot = handle;
        }
    }
    return true;
}

static bool dump(int fd, struct pg_inventory *v, bool flow, int64_t until, uint32_t serial)
{
    const unsigned op = flow ? NFT_MSG_GETFLOWTABLE : NFT_MSG_GETTABLE;
    const struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    struct {
        struct nlmsghdr msg;
        struct nfgenmsg gen;
    } request = {
        .msg = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg)),
            .nlmsg_type = (NFNL_SUBSYS_NFTABLES << 8) | op,
            .nlmsg_seq = serial,
            .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP
        },
        .gen = { .nfgen_family = AF_UNSPEC, .version = NFNETLINK_V0 }
    };
    if (sendto(fd,&request,sizeof(request),0,(const void *)&kernel,sizeof(kernel)) !=
        (ssize_t)sizeof(request)) return false;
    for (;;) {
        int64_t now = pg_ms(CLOCK_BOOTTIME);
        if (now < 0 || now >= until) return false;
        struct pollfd pfd = { .fd=fd, .events=POLLIN };
        int rc = poll(&pfd,1,(int)(until-now));
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0 || pfd.revents != POLLIN) return false;
        _Alignas(struct nlmsghdr) unsigned char buf[32768];
        struct sockaddr_nl src = {0};
        socklen_t len = sizeof(src);
        ssize_t left = recvfrom(fd,buf,sizeof(buf),MSG_TRUNC,(void *)&src,&len);
        if (left < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (left <= 0 || (size_t)left > sizeof(buf) || len != sizeof(src) ||
            src.nl_family != AF_NETLINK || src.nl_pid) return false;
        for (struct nlmsghdr *n=(void *)buf; NLMSG_OK(n,left); n=NLMSG_NEXT(n,left)) {
            if (n->nlmsg_seq != request.msg.nlmsg_seq || n->nlmsg_flags & NLM_F_DUMP_INTR)
                return false;
            if (n->nlmsg_type == NLMSG_DONE) {
                int status;
                if (n->nlmsg_len < NLMSG_LENGTH(sizeof(status)) ||
                    (size_t)left != NLMSG_ALIGN(n->nlmsg_len)) return false;
                memcpy(&status,NLMSG_DATA(n),sizeof(status));
                return status == 0;
            }
            if (!entry(v,n,flow)) return false;
        }
        if (left) return false;
    }
}

bool pg_inventory_query(struct pg_inventory *v, bool flows, struct pg_writer *reader)
{
    if (reader->fd < 0 || reader->serial > UINT32_MAX-2) return false;
    *v = (struct pg_inventory){0};
    int64_t now = pg_ms(CLOCK_BOOTTIME);
    return now >= 0 && dump(reader->fd,v,false,now+350,++reader->serial) &&
        (!flows || dump(reader->fd,v,true,now+350,++reader->serial));
}

bool pg_inventory_open(struct pg_inventory *v, bool flows, int *held)
{
    int fd = *held = socket(AF_NETLINK,SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,NETLINK_NETFILTER);
    struct pg_writer reader = { .fd=fd };
    return pg_inventory_query(v,flows,&reader);
}

bool pg_inventory(struct pg_inventory *v, bool flows)
{
    int fd;
    bool ok = pg_inventory_open(v,flows,&fd);
    if (fd >= 0) close(fd);
    return ok;
}
