#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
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
    uint32_t base;
};

static struct nlmsghdr *message(struct batch *b, int type, int flags)
{
    if (b->used + NLMSG_SPACE(sizeof(struct nfgenmsg)) > sizeof(b->data)) return NULL;
    struct nlmsghdr *n = (void *)(b->data + b->used);
    bool marker = type == NFNL_MSG_BATCH_BEGIN || type == NFNL_MSG_BATCH_END;
    n->nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));
    n->nlmsg_type = type;
    n->nlmsg_flags = NLM_F_REQUEST | flags;
    n->nlmsg_seq = b->base + ++b->seq;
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
    if (!attribute(b,n,NFTA_SET_ELEM_LIST_TABLE,"lab_measure",sizeof("lab_measure")) ||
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

// Each writer owns a private socket. A previous, duplicate
// or partial reply must never confirm a new transaction.
static bool confirmed(int fd, uint32_t base, unsigned int last, int64_t until)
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
            uint32_t seq=n->nlmsg_seq-base;
            if (n->nlmsg_type != NLMSG_ERROR || n->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr)) ||
                seq < 2 || seq >= last || !(expected & (1U << seq))) return false;
            const struct nlmsgerr *ack=NLMSG_DATA(n);
            if (ack->error || ack->msg.nlmsg_seq!=n->nlmsg_seq) return false;
            expected &= ~(1U << seq);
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

static struct pg_pending submit_batch(const struct batch *b, struct pg_writer *writer)
{
    struct pg_pending tx={.fd=-1,.writer=writer,.base=b->base};
    if (writer) {
        tx.fd=writer->fd;
        *writer=(struct pg_writer){.fd=-1};
    }
    if (tx.fd<0) tx.fd=socket(AF_NETLINK,SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,NETLINK_NETFILTER);
    if (tx.fd<0) return tx;
    struct sockaddr_nl dst = { .nl_family=AF_NETLINK };
    int64_t now=pg_ms(CLOCK_BOOTTIME);
    tx.last=b->seq;
    tx.until=now+500;
    tx.sent=now>=0 &&
        sendto(tx.fd,b->data,b->used,0,(void *)&dst,sizeof(dst)) == (ssize_t)b->used;
    return tx;
}

bool pg_permit_finish(struct pg_pending tx)
{
    if (tx.fd<0) return false;
    bool ok=tx.sent && confirmed(tx.fd,tx.base,tx.last,tx.until);
    // Releasing a netfilter socket can serialize with an urgent withdrawal
    // in the kernel. Keep one clean writer between renewals. On any error
    // or before sequence wrap, discard it and start fresh next time.
    if (ok && tx.writer && tx.base+tx.last<=UINT32_MAX-8)
        *tx.writer=(struct pg_writer){.fd=tx.fd,.serial=tx.base+tx.last};
    else
        close(tx.fd);
    return ok;
}

static bool send_batch(const struct batch *b)
{
    return pg_permit_finish(submit_batch(b,NULL));
}

// Read the full generation before looking up the table handle. Using the
// 16-bit nfgenmsg res_id here would miss wraparound on busy routers.
uint32_t pg_nft_generation(int *held)
{
    *held=-1;
    struct batch b={0};
    if (!message(&b,(NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETGEN,0)) return 0;
    int fd=socket(AF_NETLINK,SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,NETLINK_NETFILTER);
    *held=fd;
    if (fd<0) return 0;
    struct sockaddr_nl peer={.nl_family=AF_NETLINK};
    socklen_t slen=sizeof(peer);
    struct pollfd pfd={.fd=fd,.events=POLLIN};
    ssize_t len=-1;
    if (sendto(fd,b.data,b.used,0,(void *)&peer,sizeof(peer))==(ssize_t)b.used &&
        poll(&pfd,1,50)==1 && pfd.revents==POLLIN)
        len=recvfrom(fd,b.data,sizeof(b.data),MSG_TRUNC,(void *)&peer,&slen);
    struct nlmsghdr *n=(void *)b.data;
    if (len<0 || (size_t)len>sizeof(b.data) || slen!=sizeof(peer) ||
        peer.nl_family!=AF_NETLINK || peer.nl_pid || !NLMSG_OK(n,len) ||
        n->nlmsg_len<NLMSG_LENGTH(sizeof(struct nfgenmsg)) ||
        NLMSG_ALIGN(n->nlmsg_len)!=(size_t)len || n->nlmsg_seq!=b.seq ||
        n->nlmsg_type!=((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWGEN)) return 0;
    size_t left=NLMSG_PAYLOAD(n,sizeof(struct nfgenmsg));
    const unsigned char *p=b.data+NLMSG_LENGTH(sizeof(struct nfgenmsg));
    uint32_t gen=0;
    while (left>=NLA_HDRLEN) {
        const struct nlattr *a=(const void *)p;
        size_t size=NLA_ALIGN(a->nla_len);
        if (a->nla_len<NLA_HDRLEN || size>left) return 0;
        if ((a->nla_type & NLA_TYPE_MASK)==NFTA_GEN_ID) {
            if (gen || a->nla_len!=NLA_HDRLEN+sizeof(gen)) return 0;
            memcpy(&gen,p+NLA_HDRLEN,sizeof(gen));
            if (!gen) return 0;
        }
        left-=size; p+=size;
    }
    return left ? 0 : ntohl(gen);
}

// Used only for withdrawal. A zero generation disables the kernel's
// compare, so never submit it on the contended path.
bool pg_service_revoke_at(uint32_t generation)
{
    struct batch b={0};
    struct nlmsghdr *start=message(&b,NFNL_MSG_BATCH_BEGIN,0);
    uint32_t net=htonl(generation);
    return generation && start && attribute(&b,start,NFNL_BATCH_GENID,&net,sizeof(net)) &&
           elements(&b,"service_ifaces",NULL,false) &&
           message(&b,NFNL_MSG_BATCH_END,0) && send_batch(&b);
}

// Only the local service gate. Never renew, or modify the independent
// heartbeat, health, API or schedule sets on a client exit.
bool pg_service_revoke(void)
{
    struct batch b={0};
    return message(&b,NFNL_MSG_BATCH_BEGIN,0) &&
           elements(&b,"service_ifaces",NULL,false) &&
           message(&b,NFNL_MSG_BATCH_END,0) && send_batch(&b);
}

static struct pg_pending permit_batch(enum pg_set which, const struct pg_permit *p, struct pg_writer *writer)
{
    const char *set;
    switch (which) {
    case PG_HEALTH: set="healthy_ifaces"; break;
    case PG_HEARTBEAT: set="heartbeat_ifaces"; break;
    case PG_SERVICE: set="service_ifaces"; break;
    default: return (struct pg_pending){.fd=-1};
    }
    if (!p->count || p->count > PG_IFACES || p->seconds < 1 || p->seconds > 86400) return (struct pg_pending){.fd=-1};
    if (writer && writer->serial>UINT32_MAX-8)
        return (struct pg_pending){.fd=-1};
    struct batch b = {.base=writer ? writer->serial : 0};
    if (!message(&b,NFNL_MSG_BATCH_BEGIN,0) ||
        (p->continuous && !elements(&b,set,p,false)) ||
        !elements(&b,set,NULL,false) || !elements(&b,set,p,true) ||
        !message(&b,NFNL_MSG_BATCH_END,0)) return (struct pg_pending){.fd=-1};
    return submit_batch(&b,writer);
}

struct pg_pending pg_permit_submit(enum pg_set which, const struct pg_permit *p, struct pg_writer *writer)
{
    if (writer && which!=PG_SERVICE) return (struct pg_pending){.fd=-1};
    return permit_batch(which,p,writer);
}

bool pg_tick_permit(enum pg_set which, const struct pg_permit *p, struct pg_writer *writer)
{
    if (!writer || writer->fd<0 || (which!=PG_HEALTH && which!=PG_HEARTBEAT)) return false;
    return pg_permit_finish(permit_batch(which,p,writer));
}

bool pg_permit(enum pg_set which, const struct pg_permit *p)
{
    return pg_permit_finish(pg_permit_submit(which,p,NULL));
}
