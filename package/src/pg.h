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
bool pg_permit(enum pg_set which, const struct pg_permit *p);
#endif
