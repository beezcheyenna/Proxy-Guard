// SPDX-License-Identifier: MIT
#ifndef PROXY_GUARD_H
#define PROXY_GUARD_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#define PG_RUN "/var/run/proxy-guard/"
#define PG_LIB "/usr/lib/proxy-guard/"
#define PG_CORE "/usr/libexec/proxy-guard-core"
#define PG_LOCK "/var/lock/proxy-guard"
#define PG_SESSION_MAX 160

struct pg_proc {
    pid_t pid, parent;
    unsigned long long start, ticks;
    char state;
};
int64_t pg_ms(clockid_t clock_id);
ssize_t pg_read(const char *path, char *out, size_t cap);
bool pg_write(const char *path, const void *data, size_t size);
bool pg_process(pid_t pid, struct pg_proc *p);
int pg_watch_events(int fd, const char *client);
bool pg_role(const char *role, struct pg_proc *p);
bool pg_session(bool heartbeat, char *out);
bool pg_journal(const char *source, const char *data, size_t length, size_t limit);
struct pg_inventory {
    uint64_t main, path;
    bool update, offload;
};
bool pg_inventory(struct pg_inventory *v, bool flows);
#define PG_IFACES 8
enum pg_set { PG_HEALTH, PG_HEARTBEAT, PG_SERVICE };
struct pg_permit {
    char name[PG_IFACES][16];
    size_t count;
    int seconds;
    bool continuous;
};
bool pg_permit_name(struct pg_permit *p, size_t i, const char *s, size_t len);
__attribute__((visibility("hidden"))) bool pg_service_revoke(void);
// Both reads transfer socket ownership to the caller, even on failure.
// Close every nonnegative fd after the time-critical withdrawal.
__attribute__((visibility("hidden"))) uint32_t pg_nft_generation(int *held);
__attribute__((visibility("hidden"))) bool pg_inventory_open(struct pg_inventory *v, bool flows, int *held);
__attribute__((visibility("hidden"))) bool pg_service_revoke_at(uint32_t generation);
// The owner must finish every submission, including failures. Only the
// service writer needs to separate submission from confirmation/close.
// One owner, at most one request in flight. An idle writer only keeps
// a socket after all ACKs for the previous batch have been verified.
struct pg_writer {
    int fd;
    uint32_t serial;
};
// Only one child of a given role can run at a time. The parent owns the
// file descriptions. Each child gets separate read/write sequence ranges
// and must finish all its own replies. No policy or grant is cached here.
#define PG_TICK_IO "proxy_guard.private.tick.io"
#define PG_TICK_QUERIES "proxy_guard.private.queries"
#define PG_TICK_SPAN 4096U
struct pg_tick_io {
    struct pg_writer inventory, permit;
    uint32_t limit;
    pid_t worker;
    enum pg_set scope;
    bool failed, warm_queries;
};
__attribute__((visibility("hidden"))) bool pg_inventory_query(struct pg_inventory *v, bool flows, struct pg_writer *reader);
__attribute__((visibility("hidden"))) bool pg_tick_permit(enum pg_set which, const struct pg_permit *p, struct pg_writer *writer);

struct pg_pending {
    struct pg_writer *writer;
    int fd;
    uint32_t base;
    unsigned last;
    int64_t until;
    bool sent;
};
__attribute__((visibility("hidden"))) struct pg_pending pg_permit_submit(enum pg_set which, const struct pg_permit *p, struct pg_writer *writer);
__attribute__((visibility("hidden"))) bool pg_permit_finish(struct pg_pending pending);
bool pg_permit(enum pg_set which, const struct pg_permit *p);
#endif
