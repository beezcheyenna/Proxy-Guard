// SPDX-License-Identifier: MIT
#include "pg.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int64_t pg_ms(clockid_t clock_id)
{
    struct timespec ts;
    if (clock_gettime(clock_id, &ts)) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

ssize_t pg_read(const char *path, char *out, size_t cap)
{
    if (!cap) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    size_t pos = 0;
    bool ok = false;
    while (pos < cap) {
        ssize_t n = read(fd, out + pos, cap - pos);
        if (n == 0) { ok = true; break; }
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        pos += n;
    }
    close(fd);
    if (!ok) { if (pos == cap) errno = EOVERFLOW; return -1; }
    out[pos] = 0;
    return (ssize_t)pos;
}

static bool write_all(int fd, const void *data, size_t n)
{
    const char *p = data;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return false;
        p += w;
        n -= w;
    }
    return true;
}

bool pg_write(const char *path, const void *data, size_t size)
{
    char staging[256];
    int n = snprintf(staging, sizeof(staging), "%s.XXXXXX", path);
    if (n < 0 || (size_t)n >= sizeof(staging)) return false;
    int fd = mkostemp(staging, O_CLOEXEC);
    if (fd < 0) return false;
    bool ok = write_all(fd, data, size);
    if (close(fd) || !ok || rename(staging, path)) { unlink(staging); return false; }
    return true;
}

bool pg_process(pid_t pid, struct pg_proc *p)
{
    char path[64], buf[2048];
    snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
    if (pid <= 0 || pg_read(path, buf, sizeof(buf)) < 1) return false;
    char *end = strrchr(buf, ')');
    if (!end || end[1] != ' ' || !end[2]) return false;
    *p = (struct pg_proc){ .pid = pid, .state = end[2] };
    if (p->state == 'X' || p->state == 'Z') return false;

    // comm may itself contain spaces, newlines and parentheses.
    char *cur = end + 3;
    for (int i = 4; i <= 22; ++i) {
        char *next;
        unsigned long long value = strtoull(cur, &next, 10);
        if (cur == next) return false;
        if (i == 4) p->parent = (pid_t)value;
        if (i >= 14 && i <= 17) p->ticks += value;
        if (i == 22) p->start = value;
        cur = next;
    }
    return true;
}

bool pg_role(const char *role, struct pg_proc *p)
{
    char path[144], buf[512], *end;
    snprintf(path, sizeof(path), PG_RUN "%s.pid", role);
    if (pg_read(path, buf, sizeof(buf)) <= 0) return false;
    long pid = strtol(buf, &end, 10);
    if (pid <= 1 || pid > INT_MAX || (*end && strcmp(end, "\n"))) return false;
    if (!pg_process((pid_t)pid, p)) return false;
    snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
    ssize_t n = pg_read(path, buf, sizeof(buf));
    if (n < 3 || buf[n-1]) return false;
    size_t first = strlen(buf) + 1;
    if (first >= (size_t)n) return false;
    if (!strcmp(role, "fast_watch"))
        return first + sizeof(PG_LIB "fast-watch.uc") == (size_t)n &&
            !strcmp(buf + first, PG_LIB "fast-watch.uc") &&
            (!strcmp(buf, "ucode") || !strcmp(buf, "/usr/bin/ucode"));
    if (strcmp(buf, PG_CORE) || strcmp(buf + first, role) ||
        first + strlen(role) + 1 != (size_t)n) return false;
    snprintf(path, sizeof(path), "/proc/%ld/exe", pid);
    ssize_t len = readlink(path, buf, sizeof(buf));
    return len == (ssize_t)strlen(PG_CORE) && !memcmp(buf, PG_CORE, len);
}

bool pg_session(bool heartbeat, char *out)
{
    struct pg_proc main, observer, hb = {0};
    if (!pg_role("daemon", &main) || !pg_role("fast_watch", &observer) ||
        (heartbeat && !pg_role("heartbeat_watch", &hb))) return false;
    if (main.state == 'T' || main.state == 't' || observer.state == 'T' ||
        observer.state == 't' || hb.state == 'T' || hb.state == 't') return false;
    // A stopped and later continued process can keep its PID and start time.
    // The independent observer invalidates its evidence before unblocking.
    char epoch[40];
    ssize_t len = pg_read(PG_RUN "native-loss",epoch,sizeof(epoch));
    if (len < 0) {
        if (errno != ENOENT) return false;
        epoch[0] = 0;
    } else if (len != 36 || strspn(epoch,"0123456789abcdef-") != 36) return false;
    int n = snprintf(out, PG_SESSION_MAX, "%d:%llu/%d:%llu/%d:%llu/%s",
                     main.pid, main.start, observer.pid, observer.start, hb.pid, hb.start, epoch);
    return n > 0 && n < PG_SESSION_MAX;
}

// The caller holds the original per-journal lock. Reject non-files before
// opening and again on the fd, including on rotation and partial writes.
bool pg_journal(const char *source, const char *data, size_t length, size_t limit)
{
    char path[160], rotated[164];
    struct stat st;
    if (!source || !*source || strlen(source) > 50 || !data || !length || !limit) return false;
    for (const char *c = source; *c; ++c)
        if (*c != '-' && (*c < 'a' || *c > 'z')) return false;
    snprintf(path, sizeof(path), PG_RUN "%s.jsonl", source);
    if (lstat(path, &st) == 0) {
        if (!S_ISREG(st.st_mode) || st.st_nlink != 1) return false;
        if ((uint64_t)st.st_size + length > limit) {
            snprintf(rotated, sizeof(rotated), "%s.1", path);
            if (rename(path, rotated)) return false;
        }
    } else if (errno != ENOENT) return false;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1 && write_all(fd, data, length);
    return close(fd) == 0 && ok;
}
