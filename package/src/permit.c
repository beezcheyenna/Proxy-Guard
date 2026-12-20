// SPDX-License-Identifier: MIT
// Only replace the timed ifname set selected by the policy engine. All
// eligibility checks, locking and multi-set transactions stay in the caller.
// A single nf_tables batch also permits a conditional renewal. If a required
// old key has expired, the kernel aborts the flush and every addition.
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

struct batch {
    _Alignas(struct nlmsghdr) unsigned char data[2048];
    size_t used;
    unsigned int seq;
};

static struct nlmsghdr *message(struct batch *b, int type, int flags)
{
    if (b->used + NLMSG_SPACE(sizeof(struct nfgenmsg)) > sizeof(b->data)) return NULL;
    struct nlmsghdr *n = (void *)(b->data + b->used);
    bool marker = type == NFNL_MSG_BATCH_BEGIN || type == NFNL_MSG_BATCH_END;
    n->nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));
    n->nlmsg_type = type;
    n->nlmsg_flags = NLM_F_REQUEST | flags;
    n->nlmsg_seq = ++b->seq;
    struct nfgenmsg *f = NLMSG_DATA(n);
    f->nfgen_family = marker ? AF_UNSPEC : NFPROTO_INET;
    f->version = NFNETLINK_V0;
    f->res_id = marker ? htons(NFNL_SUBSYS_NFTABLES) : 0;
    b->used += NLMSG_ALIGN(n->nlmsg_len);
    return n;
}

static struct nlattr *attribute(struct batch *b, struct nlmsghdr *n,
                               int type, const void *value, size_t size)
{
    size_t allocated = NLA_ALIGN(NLA_HDRLEN + size);
    if (!n || b->used + allocated > sizeof(b->data)) return NULL;
    struct nlattr *a = (void *)(b->data + b->used);
    a->nla_type = type;
    a->nla_len = NLA_HDRLEN + size;
    if (size) memcpy((unsigned char *)a + NLA_HDRLEN, value, size);
    b->used += allocated;
    n->nlmsg_len += allocated;
    return a;
}

static void close_list(struct batch *b, struct nlattr *list)
{
    list->nla_len = b->used - ((unsigned char *)list - b->data);
}

static bool elements(struct batch *b, const char *set, const struct pg_permit *p, bool add)
{
    int op = add ? NFT_MSG_NEWSETELEM : NFT_MSG_DELSETELEM;
    struct nlmsghdr *n = message(b, (NFNL_SUBSYS_NFTABLES << 8) | op,
                                 NLM_F_ACK | (add ? NLM_F_CREATE : 0));
    if (!attribute(b,n,NFTA_SET_ELEM_LIST_TABLE,"proxy_guard",sizeof("proxy_guard")) ||
        !attribute(b,n,NFTA_SET_ELEM_LIST_SET,set,strlen(set)+1)) return false;
    if (!p) return true; // flush
    struct nlattr *list = attribute(b,n,NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED,NULL,0);
    if (!list) return false;
    uint64_t ttl = htobe64((uint64_t)p->seconds * 1000);
    for (size_t i=0; i<p->count; ++i) {
        struct nlattr *row = attribute(b,n,NFTA_LIST_ELEM | NLA_F_NESTED,NULL,0);
        struct nlattr *key = attribute(b,n,NFTA_SET_ELEM_KEY | NLA_F_NESTED,NULL,0);
        if (!row || !key || !attribute(b,n,NFTA_DATA_VALUE,p->name[i],sizeof(p->name[i])))
            return false;
        close_list(b,key);
        if (add && !attribute(b,n,NFTA_SET_ELEM_TIMEOUT,&ttl,sizeof(ttl))) return false;
        close_list(b,row);
    }
    close_list(b,list);
    return true;
}

// The socket is private to this transaction. Never interpret a partial
// reply, a sender outside the kernel or an overrun as a successful renewal.
static bool confirmed(int fd, unsigned int last, int64_t until)
{
    unsigned expected = (1U << last) - 4; // seq 1 and last are batch delimiters
    while (expected) {
        int64_t now = pg_ms(CLOCK_BOOTTIME);
        if (now < 0 || now >= until) return false;
        struct pollfd pfd = { .fd=fd, .events=POLLIN };
        int rc = poll(&pfd,1,(int)(until-now));
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0 || pfd.revents != POLLIN) return false;
        struct sockaddr_nl src = {0};
        socklen_t slen = sizeof(src);
        _Alignas(struct nlmsghdr) unsigned char data[4096];
        ssize_t left = recvfrom(fd,data,sizeof(data),MSG_TRUNC,(void *)&src,&slen);
        if (left < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (left <= 0 || (size_t)left > sizeof(data) || slen != sizeof(src) ||
            src.nl_family != AF_NETLINK || src.nl_pid != 0) return false;
        for (struct nlmsghdr *n = (void *)data; NLMSG_OK(n,left); n = NLMSG_NEXT(n,left)) {
            if (n->nlmsg_type != NLMSG_ERROR || n->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr)) ||
                n->nlmsg_seq < 2 || n->nlmsg_seq >= last ||
                ((struct nlmsgerr *)NLMSG_DATA(n))->error) return false;
            expected &= ~(1U << n->nlmsg_seq);
        }
        if (left) return false;
    }
    return true;
}

bool pg_permit_name(struct pg_permit *p, size_t i, const char *s, size_t len)
{
    if (!s || !len || i >= PG_IFACES || len >= sizeof(p->name[i])) return false;
    for (size_t n=0; n<len; ++n) {
        unsigned char c=s[n];
        if (!((c>='A' && c<='Z') || (c>='a' && c<='z') || (c>='0' && c<='9') ||
              c=='_' || c=='.' || c=='-')) return false;
    }
    memcpy(p->name[i],s,len);
    return true;
}

bool pg_permit(enum pg_set which, const struct pg_permit *p)
{
    const char *set;
    switch (which) {
    case PG_HEALTH: set="healthy_ifaces"; break;
    case PG_HEARTBEAT: set="heartbeat_ifaces"; break;
    case PG_SERVICE: set="service_ifaces"; break;
    default: return false;
    }
    if (!p->count || p->count > PG_IFACES || p->seconds < 1 || p->seconds > 86400) return false;
    struct batch b = {0};
    if (!message(&b,NFNL_MSG_BATCH_BEGIN,0) ||
        (p->continuous && !elements(&b,set,p,false)) ||
        !elements(&b,set,NULL,false) || !elements(&b,set,p,true) ||
        !message(&b,NFNL_MSG_BATCH_END,0)) return false;
    int fd = socket(AF_NETLINK,SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,NETLINK_NETFILTER);
    if (fd < 0) return false;
    struct sockaddr_nl dst = { .nl_family=AF_NETLINK };
    int64_t now=pg_ms(CLOCK_BOOTTIME);
    bool ok = now>=0 &&
        sendto(fd,b.data,b.used,0,(void *)&dst,sizeof(dst)) == (ssize_t)b.used &&
        confirmed(fd,b.seq,now+500);
    close(fd);
    return ok;
}
