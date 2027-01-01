if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
def edit(f,changes):
 p=P(f)
 s=p.read_text()
 for a,b in changes:
  assert s.count(a)==1,(p,a)
  s=s.replace(a,b)
 p.write_text(s)
sig="pg_permit_submit(enum pg_set which, const struct pg_permit *p)"
new="pg_permit_submit(enum pg_set which, const struct pg_permit *p, struct pg_writer *writer)"
edit("package/src/pg.h",[(sig,new),('struct pg_pending {\n    int fd;', '''// One owner, at most one request in flight. An idle writer only keeps
// a socket after all ACKs for the previous batch have been verified.
struct pg_writer {
    int fd;
    uint32_t serial;
};
struct pg_pending {
    struct pg_writer *writer;
    int fd;
    uint32_t base;''')])
edit("package/src/permit.c",[
(sig,new),
('    unsigned int seq;','    unsigned int seq;\n    uint32_t base;'),
('n->nlmsg_seq = ++b->seq;', 'n->nlmsg_seq = b->base + ++b->seq;'),
('''// The socket is private to this transaction. Never interpret a partial
// reply, a sender outside the kernel or an overrun as a successful renewal.
static bool confirmed(int fd, unsigned int last, int64_t until)''','''// Only the service writer reuses its private socket. A previous, duplicate
// or partial reply must never confirm a new transaction.
static bool confirmed(int fd, uint32_t base, unsigned int last, int64_t until)'''),
('''            if (n->nlmsg_type != NLMSG_ERROR || n->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr)) ||
                n->nlmsg_seq < 2 || n->nlmsg_seq >= last ||
                ((struct nlmsgerr *)NLMSG_DATA(n))->error) return false;
            expected &= ~(1U << n->nlmsg_seq);''','''            uint32_t seq=n->nlmsg_seq-base;
            if (n->nlmsg_type != NLMSG_ERROR || n->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr)) ||
                seq < 2 || seq >= last || !(expected & (1U << seq))) return false;
            const struct nlmsgerr *ack=NLMSG_DATA(n);
            if (ack->error || ack->msg.nlmsg_seq!=n->nlmsg_seq) return false;
            expected &= ~(1U << seq);'''),
('''static struct pg_pending submit_batch(const struct batch *b)
{
    struct pg_pending tx={.fd=socket(AF_NETLINK,SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,NETLINK_NETFILTER)};''','''static struct pg_pending submit_batch(const struct batch *b, struct pg_writer *writer)
{
    struct pg_pending tx={.fd=-1,.writer=writer,.base=b->base};
    if (writer) {
        tx.fd=writer->fd;
        *writer=(struct pg_writer){.fd=-1};
    }
    if (tx.fd<0) tx.fd=socket(AF_NETLINK,SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,NETLINK_NETFILTER);'''),
('''    bool ok=tx.sent && confirmed(tx.fd,tx.last,tx.until);
    close(tx.fd);''','''    bool ok=tx.sent && confirmed(tx.fd,tx.base,tx.last,tx.until);
    // Releasing a netfilter socket can serialize with an urgent withdrawal
    // in the kernel. Keep one clean writer between renewals. On any error
    // or before sequence wrap, discard it and start fresh next time.
    if (ok && tx.writer && tx.base+tx.last<=UINT32_MAX-8)
        *tx.writer=(struct pg_writer){.fd=tx.fd,.serial=tx.base+tx.last};
    else
        close(tx.fd);'''),
('pg_permit_finish(submit_batch(b))','pg_permit_finish(submit_batch(b,NULL))'),
('    struct batch b = {0};\n    if (!message(&b,NFNL_MSG_BATCH_BEGIN,0) ||','''    if (writer && (which!=PG_SERVICE || writer->serial>UINT32_MAX-8))
        return (struct pg_pending){.fd=-1};
    struct batch b = {.base=writer ? writer->serial : 0};
    if (!message(&b,NFNL_MSG_BATCH_BEGIN,0) ||'''),
('return submit_batch(&b);','return submit_batch(&b,writer);'),
('pg_permit_submit(which,p)','pg_permit_submit(which,p,NULL)')])
edit('package/src/lease-watch.h',[
('static pthread_mutex_t submission=PTHREAD_MUTEX_INITIALIZER;', '''static pthread_mutex_t submission=PTHREAD_MUTEX_INITIALIZER;
static struct pg_writer service_writer={.fd=-1};

// Only the main thread can hold a writer. The exit thread always uses
// a separate, single-use socket for withdrawal.
static void lease_disconnect(void)
{
    if (service_writer.fd>=0) close(service_writer.fd);
    service_writer=(struct pg_writer){.fd=-1};
}'''),
('pg_permit_submit(PG_SERVICE,p)','pg_permit_submit(PG_SERVICE,p,&service_writer)'),
('''        pg_service_revoke();
        return false;
    }
    return true;
}''','''        pg_service_revoke();
        lease_disconnect();
        return false;
    }
    return true;
}'''),
('''        pw_error=err;
        pg_service_revoke();''','''        pw_error=err;
        pg_service_revoke();
        lease_disconnect();''')])
edit('package/src/observe.c',[
('        lease_stop();\n        return ucv_boolean_new(pg_permit','        lease_stop();\n        lease_disconnect();\n        return ucv_boolean_new(pg_permit'),
('    if (!name) lease_stop();','    if (!name) { lease_stop(); lease_disconnect(); }'),
('    lease_stop();\n    return ucv_boolean_new(pg_service_revoke());','    lease_stop();\n    bool ok=pg_service_revoke();\n    lease_disconnect();\n    return ucv_boolean_new(ok);')])
edit('tests/native_lease_test.c',[(sig.replace('which','set'),new.replace('which','set')),('    assert(set==PG_SERVICE && p->seconds==6);','    assert(set==PG_SERVICE && p->seconds==6 && writer==&service_writer);')])
