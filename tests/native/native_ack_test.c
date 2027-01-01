// SPDX-License-Identifier: MIT
// Simulate kernel responses using only anonymous descriptors. No nft rules.
#include "../../package/src/pg.h"
#include <assert.h>
#include <stdio.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>

enum scenario { VALID, LATE, DUP, ERROR_ACK, TRUNCATED, SPOOFED, PARTIAL, WRONG_INNER, SEND_ERROR };
static enum scenario test;
static unsigned base_seq, last_seq, reads, created;
static int fake_socket(int family, int type, int protocol)
{
    assert(family==AF_NETLINK && (type&SOCK_CLOEXEC) && protocol==NETLINK_NETFILTER);
    created++;
    return eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
}
static ssize_t fake_sendto(int fd, const void *data, size_t size, int flags,
                           const struct sockaddr *dst, socklen_t len)
{
    assert(fcntl(fd,F_GETFD)>=0 && !flags && len==sizeof(struct sockaddr_nl));
    assert(dst->sa_family==AF_NETLINK && !((const struct sockaddr_nl *)dst)->nl_pid);
    const struct nlmsghdr *n=data;
    base_seq=n->nlmsg_seq-1;
    last_seq=base_seq;
    size_t left=size;
    for (; NLMSG_OK(n,left);n=NLMSG_NEXT(n,left)) assert(n->nlmsg_seq==++last_seq);
    assert(!left && last_seq-base_seq==5);
    reads=0;
    return test==SEND_ERROR ? -1 : (ssize_t)size;
}
static int fake_poll(struct pollfd *fds, nfds_t n, int ms)
{
    assert(n==1 && ms>0 && ms<=500);
    if (test==PARTIAL && reads) return 0;
    fds->revents=POLLIN;
    return 1;
}
static ssize_t fake_recvfrom(int fd, void *data, size_t size, int flags,
                             struct sockaddr *src, socklen_t *len)
{
    assert(fcntl(fd,F_GETFD)>=0 && flags==MSG_TRUNC && size>=NLMSG_SPACE(sizeof(struct nlmsgerr)));
    assert(*len==sizeof(struct sockaddr_nl));
    struct sockaddr_nl *peer=(void *)src;
    peer->nl_family=AF_NETLINK;
    peer->nl_pid=test==SPOOFED ? 42 : 0;
    struct nlmsghdr *h=data;
    assert(reads<3);
    // Reverse order is legal. Every expected ACK must be present exactly once.
    *h=(struct nlmsghdr){.nlmsg_type=NLMSG_ERROR,.nlmsg_seq=last_seq-1-reads,
                          .nlmsg_len=NLMSG_LENGTH(sizeof(struct nlmsgerr))};
    if (test==LATE) h->nlmsg_seq-=5;
    if (test==DUP && reads) h->nlmsg_seq=last_seq-1;
    struct nlmsgerr *err=NLMSG_DATA(h);
    *err=(struct nlmsgerr){.error=test==ERROR_ACK ? -EPERM : 0};
    err->msg.nlmsg_seq=h->nlmsg_seq+(test==WRONG_INNER);
    reads++;
    return test==TRUNCATED ? (ssize_t)size+1 : (ssize_t)h->nlmsg_len;
}
#define socket fake_socket
#define sendto fake_sendto
#define poll fake_poll
#define recvfrom fake_recvfrom
#include "../../package/src/permit.c"

int main(void)
{
    struct pg_writer w={.fd=-1};
    struct pg_permit p={.seconds=4,.continuous=true,.count=1};
    assert(pg_permit_name(&p,0,"br-lan",6));
    for (unsigned i=0;i<1024;i++) {
        struct pg_pending tx=pg_permit_submit(PG_SERVICE,&p,&w);
        assert(tx.fd>=0 && w.fd==-1 && tx.base==5*i);
        assert(pg_permit_finish(tx) && w.fd==tx.fd && w.serial==5*i+5);
    }
    assert(created==1);
    for (enum pg_set which=PG_HEALTH;which<=PG_HEARTBEAT;which++) {
        int fd=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
        assert(fd>=0);
        struct pg_writer tick={.fd=fd};
        assert(!pg_tick_permit(PG_SERVICE,&p,&tick));
        for (unsigned i=0;i<64;i++) {
            tick.serial=i*PG_TICK_SPAN;
            assert(pg_tick_permit(which,&p,&tick));
            assert(base_seq==i*PG_TICK_SPAN && tick.serial==base_seq+5 && tick.fd==fd);
        }
        test=LATE;
        assert(!pg_tick_permit(which,&p,&tick) && tick.fd==-1);
        test=VALID;
    }
    assert(created==1);
    assert(!pg_permit_finish(pg_permit_submit(PG_HEARTBEAT,&p,&w)));
    for (enum scenario fault=LATE;fault<=SEND_ERROR;fault++) {
        test=fault;
        int old=w.fd;
        assert(old>=0 && !pg_permit_finish(pg_permit_submit(PG_SERVICE,&p,&w)));
        assert(w.fd==-1 && !w.serial && fcntl(old,F_GETFD)==-1 && errno==EBADF);
        test=VALID;
        assert(pg_permit_finish(pg_permit_submit(PG_SERVICE,&p,&w)));
        assert(w.fd>=0 && w.serial==5);
    }
    w.serial=UINT32_MAX-8;
    assert(pg_permit_finish(pg_permit_submit(PG_SERVICE,&p,&w)));
    assert(w.fd==-1 && !w.serial);
    assert(pg_permit(PG_SERVICE,&p) && !base_seq);
    puts("PASS 1024 renewals, 8 failed replies or sends, fresh retry, sequence rollover and separate scopes");
}
