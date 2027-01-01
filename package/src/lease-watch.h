// SPDX-License-Identifier: MIT
#ifndef PG_LEASE_WATCH_H
#define PG_LEASE_WATCH_H
#include "lease-early.h"
#include <fcntl.h>

// The normal watcher can be reading a large nft ruleset when a client
// exits. During an active grant, wait independently on an immutable copy
// of the same pidfds. The waiter can only clear the local service set.
// It never touches the VM, live watch array or any renewal operation.
#include <pthread.h>
#include <sys/eventfd.h>
#include <sys/file.h>

struct lease_watch {
    pthread_t thread;
    struct pollfd events[PW_MAX+2]; // stop, pidfds, optional link socket
    struct early_watch early;
    int notice;
    unsigned initial;
    size_t count;
    struct stat policy, control;
    uint64_t instance;
    int64_t deadline;
    bool tripped; // protected by submission
};
// Only the main thread switches slots. Each worker owns an immutable
// snapshot until joined. Never copy or relocate a running snapshot.
static struct lease_watch watches[2];
static struct lease_watch *active_watch=&watches[0];
static pthread_mutex_t submission=PTHREAD_MUTEX_INITIALIZER;
static struct pg_writer service_writer={.fd=-1};

// Only the main thread can hold a writer. The exit thread always uses
// a separate, single-use socket for withdrawal.
static void lease_disconnect(void)
{
    if (service_writer.fd>=0) close(service_writer.fd);
    service_writer=(struct pg_writer){.fd=-1};
}

static bool same_file(const char *path, const struct stat *old)
{
    struct stat st;
    if (lstat(path,&st)) return !old->st_ino && errno==ENOENT;
    return st.st_dev==old->st_dev && st.st_ino==old->st_ino &&
        st.st_ctim.tv_sec==old->st_ctim.tv_sec && st.st_ctim.tv_nsec==old->st_ctim.tv_nsec;
}

static bool lease_current(const struct lease_watch *w)
{
    int64_t now=pg_ms(CLOCK_BOOTTIME);
    return now>=0 && now<w->deadline &&
        same_file(PG_RUN "firewall.json",&w->policy) &&
        same_file(PG_RUN "control-generation",&w->control) &&
        access(PG_RUN "stopped",F_OK)<0 && errno==ENOENT &&
        access(PG_RUN "removing",F_OK)<0 && errno==ENOENT &&
        access(PG_RUN "update-guard.active",F_OK)<0 && errno==ENOENT;
}

// A long fw4 operation must not leave the old service permission usable.
// The only permitted write during contention is an atomic withdrawal from
// the exact table used for this lease. Check the kernel generation first,
// then the handle and saved policy. A concurrent replacement aborts the
// entire batch. Unknown identities fall back to the normal locked retry.
static bool lease_revoke_busy(const struct lease_watch *w)
{
    if (!w->instance || !lease_current(w)) return false;
    for (int attempt=0;attempt<3;attempt++) {
        // Closing a netfilter socket may wait for nftables cleanup.
        // Keep independent replies and all checks ahead of the write,
        // but never wait for that cleanup between the reads and revoke.
        int generation_fd=-1, inventory_fd=-1;
        uint32_t gen=pg_nft_generation(&generation_fd);
        struct pg_inventory table;
        bool current=gen && pg_inventory_open(&table,false,&inventory_fd) &&
            table.main==w->instance && !table.update && lease_current(w);
        bool revoked=current && pg_service_revoke_at(gen);
        if (inventory_fd>=0) close(inventory_fd);
        if (generation_fd>=0) close(generation_fd);
        if (revoked || !current) return revoked;
    }
    return false;
}

enum { LEASE_PIDFD=256 };
static unsigned lease_reason(struct lease_watch *w)
{
    if (w->initial) return w->initial;
    struct early_watch *e=&w->early;
    bool link=w->events[w->count].fd>=0;
    int64_t next=pg_ms(CLOCK_BOOTTIME)+EARLY_MS;
    for (;;) {
        int64_t now=pg_ms(CLOCK_BOOTTIME);
        if (now<0 || now>=w->deadline) return 0;
        int64_t until=e->count && next<w->deadline ? next : w->deadline;
        int n=poll(w->events,w->count+link,until>now ? (int)(until-now) : 0);
        if (n<0 && errno==EINTR) continue;
        if (n<0) return 0;
        for (size_t i=1;i<w->count;i++) {
            if (w->events[i].revents&(POLLIN|POLLHUP)) return LEASE_PIDFD;
            // Do not spin if a descriptor can no longer be polled.
            if (w->events[i].revents&(POLLERR|POLLNVAL)) return LEASE_PIDFD;
        }
        if (link && w->events[w->count].revents) {
            struct pollfd *r=&w->events[w->count];
            if ((r->revents & (POLLERR|POLLHUP|POLLNVAL)) || early_link_event(e,r->fd))
                return PW_TUN;
        }
        if (w->events[0].revents) return 0;
        if (e->count && (now=pg_ms(CLOCK_BOOTTIME))>=next) {
            unsigned bits=early_scan(e,EARLY_BATCH);
            if (bits) return bits;
            next=now+EARLY_MS;
        }
    }
}

static void *lease_wait(void *arg)
{
    struct lease_watch *w=arg;
    unsigned reason=lease_reason(w);
    if (!reason) return NULL;
    // Order the exit against the last pidfd check and the grant send.
    // Never wait here for a netlink ACK, socket close or thread join.
    pthread_mutex_lock(&submission);
    w->tripped=true;
    // The main loop already polls pidfds. For earlier signals, wake it
    // explicitly so it records the interruption and requires fresh proof.
    if (reason!=LEASE_PIDFD) {
        uint64_t value=reason;
        while (write(w->notice,&value,sizeof(value))<0 && errno==EINTR) {}
    }
    pthread_mutex_unlock(&submission);
    int fd=open("/var/run/fw4.lock",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return NULL;
    if (flock(fd,LOCK_SH|LOCK_NB)==0) {
        if (lease_current(w)) pg_service_revoke();
    } else if (errno==EWOULDBLOCK) {
        lease_revoke_busy(w);
    }
    close(fd);
    return NULL;
}

static void lease_close(struct lease_watch *w)
{
    if (w->notice>=0) close(w->notice);
    if (w->events[w->count].fd>=0) close(w->events[w->count].fd);
    while (w->early.count) close(w->early.targets[--w->early.count].fd);
    while (w->count) close(w->events[--w->count].fd);
}

static void lease_stop(void)
{
    struct lease_watch *w=active_watch;
    if (!w->count) return;
    uint64_t one=1;
    while (write(w->events[0].fd,&one,sizeof(one))<0 && errno==EINTR) {}
    pthread_join(w->thread,NULL);
    // An event may arrive after the pre-renewal check. Carry it to the
    // new snapshot even if the interface is already up again.
    pw_notice=-1;
    pw_exits|=pw_take_notice(w->notice);
    lease_close(w);
}

// A failed preparation leaves the previous snapshot intact.
static int lease_start(struct lease_watch *w, int seconds, bool any, uint64_t instance)
{
    w->tripped=false;
    w->initial=0;
    w->notice=-1;
    w->early=(struct early_watch){0};
    w->instance=instance;
    if (!pw_count) return 0;
    if (lstat(PG_RUN "firewall.json",&w->policy)) return errno;
    w->control=(struct stat){0};
    if (lstat(PG_RUN "control-generation",&w->control) && errno!=ENOENT) return errno;
    int stop=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
    if (stop<0) return errno;
    w->events[w->count++]=(struct pollfd){stop,POLLIN,0};
    for (size_t i=0;i<pw_count;i++) {
        if (pw_slots[i].fd<0 || (!any && pw_slots[i].role==PW_CORE)) continue;
        int fd=fcntl(pw_slots[i].fd,F_DUPFD_CLOEXEC,3);
        if (fd<0) { int err=errno;w->events[w->count].fd=-1;lease_close(w);return err; }
        w->events[w->count++]=(struct pollfd){fd,POLLIN,0};
    }
    w->events[w->count]=(struct pollfd){-1,POLLIN,0};
    for (size_t i=0;i<pw_count;i++)
        if (any || pw_slots[i].role==PW_MANAGER) early_add(&w->early,&pw_slots[i]);
    if (any && pw_nlinks) {
        int fd=early_subscribe();
        if (fd>=0) {
            w->events[w->count].fd=fd;
            w->early.nlinks=pw_nlinks;
            memcpy(w->early.links,pw_links,pw_nlinks*sizeof(*pw_links));
            if (!early_links_up(&w->early,fd)) w->initial|=PW_TUN;
        }
    }
    if (w->early.count || w->early.nlinks) {
        w->notice=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
        if (w->notice<0) { int err=errno;lease_close(w);return err; }
        w->initial|=early_scan(&w->early,PW_MAX);
    } else if (w->count==1) { lease_close(w);return 0; }
    int64_t started=pg_ms(CLOCK_BOOTTIME);
    if (started<0) { lease_close(w);return EIO; }
    w->deadline=started+seconds*1000;
    int err=pthread_create(&w->thread,NULL,lease_wait,w);
    if (err) lease_close(w);
    return err;
}

// Propagate events consumed here to the main state machine as well.
static bool lease_exited(struct lease_watch *w, bool any)
{
    pw_exits=pw_poll(0);
    return w->initial || w->tripped || (pw_exits & PW_MANAGER) || (any && (pw_exits & (PW_CORE|PW_TUN)));
}

// Only the main watcher grants under the existing shared fw4 lock.
// Attach the next reader before retiring the old one. The kernel keeps
// pidfd readiness even if the new thread has not been scheduled yet.
static bool lease_grant(const struct pg_permit *p, bool any, uint64_t instance)
{
    struct lease_watch *next=active_watch==watches ? &watches[1] : &watches[0];
    int err=lease_start(next,p->seconds,any,instance);
    if (err) {
        pw_error=err;
        pg_service_revoke();
        lease_disconnect();
        return false;
    }
    lease_stop();
    active_watch=next;
    pw_notice=next->notice;

    // If the worker won, do not submit a new permission. Otherwise it can
    // withdraw the submitted batch while the writer waits for confirmation.
    pthread_mutex_lock(&submission);
    bool valid=!lease_exited(next,any) && (!next->count || lease_current(next));
    struct pg_pending tx={.fd=-1};
    if (valid) tx=pg_permit_submit(PG_SERVICE,p,&service_writer);
    pthread_mutex_unlock(&submission);

    bool ok=pg_permit_finish(tx);
    pthread_mutex_lock(&submission);
    bool exited=lease_exited(next,any);
    pthread_mutex_unlock(&submission);
    if (!ok || exited) {
        pg_service_revoke();
        lease_disconnect();
        return false;
    }
    return true;
}
#endif
