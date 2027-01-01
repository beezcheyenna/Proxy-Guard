// SPDX-License-Identifier: MIT
// Each procd role owns a warm, read-only interpreter image. Only a short
// lived fork may operate on UCI, acquire a lock or retain probe credentials.
#include "pg.h"
#include <errno.h>
#include <fcntl.h>
#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netlink.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

enum role { MAIN, BEAT, SUPERVISOR, ROLES };
static const struct role_config {
    const char *name, *action, *lock, *script, *module;
} roles[ROLES] = {
    { "daemon", "tick", PG_LOCK ".lock", PG_LIB "main.lua", "worker" },
    { "heartbeat_watch", "heartbeat", PG_LOCK "-heartbeat.lock", PG_LIB "extension-main.lua", "extensions" },
    { "supervisor", "supervise", PG_LOCK "-supervision.lock", PG_LIB "main.lua", "supervision" }
};
static volatile sig_atomic_t leaving;
static void terminate(int sig) { (void)sig; leaving = 1; }
static bool stopped(void)
{
    return leaving || access(PG_RUN "stopped", F_OK) == 0 || access(PG_RUN "removing", F_OK) == 0;
}

static lua_State *prepare(enum role r)
{
    const struct role_config *role = &roles[r];
    lua_State *L = luaL_newstate();
    if (!L) return NULL;
    luaL_openlibs(L);
    lua_newtable(L);
    lua_pushstring(L, role->action);
    lua_rawseti(L, -2, 1);
    lua_setglobal(L, "arg");
    lua_pushstring(L, role->module);
    lua_setglobal(L, "pg_role");
    if (luaL_dostring(L,
        "package.path='/usr/lib/?.lua;'..package.path\n"
        "package.cpath='/usr/lib/lua/?.so;'..package.cpath\n"
        "local native=require 'proxy_guard_native'\n"
        "pg_parse=require('luci.jsonc').parse\n"
        "local core=require 'proxy-guard.core'\n"
        "assert(native.version==core.VERSION and type(native.https_batch)=='function' "
        "and type(native.with_firewall)=='function' and type(native.permit)=='function' and type(native.udp_probe)=='function','native version or interface mismatch')\n"
        "require 'proxy-guard.settings'\n"
        "require 'proxy-guard.journal'\n"
        "require('proxy-guard.'..pg_role)\n"
        "if pg_role~='supervision' then require 'proxy-guard.worker'; "
        "require 'proxy-guard.extensions'; require 'proxy-guard.public-heartbeat' end\n"
        "pg_role=nil;collectgarbage('collect')") ||
        luaL_loadfile(L, role->script)) {
        fprintf(stderr, "Proxy Guard %s: %.320s\n", role->name, lua_tostring(L, -1));
        lua_close(L);
        return NULL;
    }
    return L;
}

static int changes(bool stream)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | (stream ? 0 : SOCK_NONBLOCK), NETLINK_NETFILTER);
    if (fd < 0) return -1;
    if (stream) {
        // A stock country list can emit thousands of notifications in a
        // single transaction. Raise only this listener's queue limit. Normal
        // SO_RCVBUF can succeed while silently clamping to rmem_max.
        int bytes = 4 * 1024 * 1024;
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &bytes, sizeof(bytes)) < 0)
            (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof(bytes));
    }
    struct sockaddr_nl addr = { .nl_family = AF_NETLINK, .nl_groups = 1u << (NFNLGRP_NFTABLES - 1) };
    if (bind(fd, (void *)&addr, sizeof(addr))) { close(fd); return -1; }
    return fd;
}

// Set element notifications are frequent (including our own permits). The
// scoped policy check still runs periodically if notifications are lost.
// After a confirmed disable, table notifications still matter for late
// firewall restores. Do not run a full cleanup for unrelated proxy rules.
static bool owned_table(const struct nlmsghdr *msg)
{
    if (msg->nlmsg_len < NLMSG_LENGTH(sizeof(struct nfgenmsg))) return true;
    size_t size = NLMSG_PAYLOAD(msg, sizeof(struct nfgenmsg));
    const unsigned char *p = (const unsigned char *)NLMSG_DATA(msg) +
                              NLMSG_ALIGN(sizeof(struct nfgenmsg));
    while (size >= NLA_HDRLEN) {
        const struct nlattr *a = (const void *)p;
        if (a->nla_len < NLA_HDRLEN || (size_t)NLA_ALIGN(a->nla_len) > size) return true;
        if ((a->nla_type & NLA_TYPE_MASK) == NFTA_TABLE_NAME) {
            const char *name = (const char *)p + NLA_HDRLEN;
            size_t length = a->nla_len - NLA_HDRLEN;
            if (!length || name[length-1]) return true;
            return !strcmp(name,"proxy_guard") || !strcmp(name,"proxy_guard_update") ||
                   !strcmp(name,"proxy_guard_path");
        }
        p += NLA_ALIGN(a->nla_len);
        size -= NLA_ALIGN(a->nla_len);
    }
    return true;
}

static bool firewall_events(int fd, bool disabled)
{
    union { struct nlmsghdr align; unsigned char data[16384]; } u;
    bool changed = false;
    for (int batch = 0; batch < 32; ++batch) {
        ssize_t n = recv(fd, u.data, sizeof(u.data), MSG_DONTWAIT | MSG_TRUNC);
        if (n < 0) return changed || errno != EAGAIN;
        if (n == 0 || (size_t)n > sizeof(u.data)) return true;
        for (struct nlmsghdr *msg = (void *)u.data; NLMSG_OK(msg, n); msg = NLMSG_NEXT(msg, n)) {
            if (msg->nlmsg_type == NLMSG_OVERRUN || msg->nlmsg_type == NLMSG_ERROR) changed = true;
            if (NFNL_SUBSYS_ID(msg->nlmsg_type) != NFNL_SUBSYS_NFTABLES) continue;
            if (disabled) {
                if (NFNL_MSG_TYPE(msg->nlmsg_type) == NFT_MSG_NEWTABLE && owned_table(msg))
                    changed = true;
                continue;
            }
            switch (NFNL_MSG_TYPE(msg->nlmsg_type)) {
            case NFT_MSG_NEWTABLE: case NFT_MSG_DELTABLE:
            case NFT_MSG_NEWCHAIN: case NFT_MSG_DELCHAIN:
            case NFT_MSG_NEWRULE: case NFT_MSG_DELRULE:
            case NFT_MSG_NEWSET: case NFT_MSG_DELSET:
            case NFT_MSG_NEWFLOWTABLE: case NFT_MSG_DELFLOWTABLE:
                changed = true;
            }
        }
    }
    return true;
}

static bool important(enum role r, const char *n)
{
    if (!strcmp(n,"removing") || !strcmp(n,"stopped") || !strcmp(n,"control-generation")) return true;
    if (r == SUPERVISOR)
        return !strcmp(n,"pw-watch-request") || !strcmp(n,"pw-full-request");
    if (!strcmp(n,"native-loss") || !strcmp(n,"clock-epoch") || !strcmp(n,"recovery-hold.json") ||
        !strcmp(n,"update-guard.active") || !strcmp(n,"fast-poll") ||
        !strcmp(n,"schedule-poll")) return true;
    if (r == BEAT) return !strcmp(n,"firewall.json") || !strcmp(n,"pw-heartbeat-wake");
    return !strcmp(n,"heartbeat.json") || !strcmp(n,"pw-set-change") || !strcmp(n,"pw-decision.json") ||
           !strcmp(n,"api-requests.json") || !strcmp(n,"pw-scope-change");
}

static bool notifications(int fd, int cfg, enum role r, bool *available)
{
    union { struct inotify_event align; char data[8192]; } u;
    bool wake = false;
    for (int batch = 0; batch < 16; ++batch) {
        ssize_t size = read(fd, u.data, sizeof(u.data));
        if (size < 0) return wake || errno != EAGAIN;
        if (!size) break;
        for (size_t pos = 0; pos + sizeof(struct inotify_event) <= (size_t)size;) {
            const struct inotify_event *ev = (void *)(u.data + pos);
            pos += sizeof(*ev) + ev->len;
            if (ev->mask & (IN_IGNORED | IN_UNMOUNT | IN_MOVE_SELF | IN_DELETE_SELF)) {
                *available = false;
                wake = true;
            }
            if (ev->mask & IN_Q_OVERFLOW) wake = true;
            if (!ev->len) continue;
            if (ev->wd == cfg) {
                if (!strcmp(ev->name, "proxy_guard") || !strcmp(ev->name,"firewall") ||
                    !strcmp(ev->name,"network") || !strcmp(ev->name,"passwall") ||
                    !strcmp(ev->name,"passwall2") || !strcmp(ev->name,"homeproxy") ||
                    !strcmp(ev->name,"openclash") || !strcmp(ev->name,"nikki")) wake = true;
            } else if (important(r, ev->name)) wake = true;
        }
    }
    return wake;
}

// Never put json-c into the executable's global symbol scope. libnftables
// uses Jansson, which has incompatible routines with the very same names.
// Parse bounded wake hints with the already loaded, local Lua binding.
struct hints {
    bool disabled, heartbeat, healthy, dormant;
    double heartbeat_expires, applied_expires, wake, elements_since;
};

static bool flag(lua_State *L, const char *key, bool expected)
{
    lua_getfield(L,-1,key);
    bool yes = lua_isboolean(L,-1) && !!lua_toboolean(L,-1) == expected;
    lua_pop(L,1);
    return yes;
}

static double number(lua_State *L, const char *key)
{
    lua_getfield(L,-1,key);
    double v = lua_type(L,-1) == LUA_TNUMBER ? lua_tonumber(L,-1) : 0;
    lua_pop(L,1);
    return v;
}

static bool snapshot(lua_State *L, const char *path, struct hints *h)
{
    char *buf = malloc(262145);
    if (!buf) return false;
    ssize_t n = pg_read(path, buf, 262145);
    if (n<=0) { free(buf); return false; }
    int top = lua_gettop(L);
    lua_getglobal(L,"pg_parse");
    lua_pushlstring(L,buf,n);
    free(buf);
    bool ok = lua_pcall(L,1,1,0)==0 && lua_istable(L,-1);
    if (ok) {
        h->wake = number(L,"wake_uptime");
        h->elements_since = number(L,"passwall_elements_since");
        h->disabled = flag(L,"enabled",false);
        lua_getfield(L,-1,"resources");
        bool metrics = !lua_isnil(L,-1);
        lua_pop(L,1);
        h->dormant = !metrics && flag(L,"active_enabled",false);
        h->applied_expires = number(L,"applied_expires");
        bool allowed = flag(L,"blocked",false) && !flag(L,"passwall_path_pending",true);
        lua_getfield(L,-1,"phase");
        const char *phase = lua_tostring(L,-1);
        allowed = allowed && phase && !strcmp(phase,"healthy");
        lua_pop(L,1);
        lua_getfield(L,-1,"heartbeat");
        if (lua_istable(L,-1)) {
            h->heartbeat = flag(L,"enabled",true);
            h->heartbeat_expires = number(L,"expires_uptime");
            h->healthy = allowed && flag(L,"last_ok",true) && flag(L,"allowed",true) &&
                         flag(L,"stale",false);
        }
    }
    lua_settop(L,top);
    lua_gc(L,LUA_GCSTEP,64);
    return ok;
}

static int delay_ms(lua_State *L, enum role r, int rc, bool watch, bool nft_watch, bool *idle)
{
    if (r == SUPERVISOR) {
        struct hints supervisor = {0};
        if (!rc && watch && snapshot(L, PG_RUN "supervision.json", &supervisor) &&
            supervisor.dormant) return 12000;
        return 5000;
    }
    if (rc == 75) return 200;
    if (rc) return 1000;
    const int64_t now = pg_ms(CLOCK_BOOTTIME);
    if (now < 0) return 1000;
    int delay = 1000;
    struct hints hints = {0};
    if (r == BEAT) {
        if (access(PG_RUN "heartbeat-poll", F_OK)) return watch ? 15000 : 5000;
        if (!watch || !access(PG_RUN "fast-poll", F_OK)) return 1000;
        if (!snapshot(L,PG_RUN "heartbeat-health.json",&hints)) return delay;
        double due = hints.wake * 1000.0 - now;
        if (due > 0) delay = due > 3000 ? 3000 : (due < 100 ? 100 : (int)due + 1);
        return delay;
    }
    if (!access(PG_RUN "fast-poll", F_OK) || !access(PG_RUN "health-poll", F_OK) ||
        !access(PG_RUN "schedule-poll", F_OK)) return 1000;
    if (!snapshot(L,PG_RUN "status.json",&hints)) return delay;
    if (hints.elements_since > 0) return 250;
    if (hints.disabled) {
        // A successful disable has already removed the persistent include
        // and verified the live rules. Never suppress the residual check.
        *idle = true;
        delay = watch && nft_watch ? 12000 : 5000;
    } else if (hints.heartbeat || !access(PG_RUN "heartbeat-poll", F_OK)) {
        if (watch && nft_watch && hints.healthy &&
            hints.heartbeat_expires * 1000 > now + 6000 &&
            hints.applied_expires * 1000 > now + 6000)
            // A fresh heartbeat receipt wakes the main role, even when its
            // HTTPS exchange completes just after the normal 3s interval.
            delay = 3750;
    } else {
        char buf[48], *end;
        delay = 5000;
        if (pg_read(PG_RUN "probe-wake", buf, sizeof(buf)) > 0) {
            long long sec = strtoll(buf, &end, 10);
            if (end != buf && (!*end || !strcmp(end, "\n")) && sec >= 0 &&
                sec <= now / 1000 + 5) {
                long long ms = sec * 1000 - now;
                if (ms < delay) delay = ms > 100 ? (int)ms : 100;
            }
        }
    }
    return delay;
}

static void child_init(pid_t parent, int signal_on_exit)
{
    signal(SIGINT, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGHUP, SIG_DFL);
    if (setpgid(0,0) || prctl(PR_SET_PDEATHSIG, signal_on_exit) || getppid() != parent) _exit(1);
    int fd = open("/dev/null", O_RDWR);
    if (fd < 0 || dup2(fd, STDIN_FILENO) < 0 || dup2(fd, STDOUT_FILENO) < 0) _exit(1);
    if (fd > STDERR_FILENO) close(fd);
}

// Block the four relevant signals between checking the stop flag and
// waiting for the child. A termination in that gap must wake the runner
// even if an in-flight probe or its descendants are still blocked.
static int child_status(pid_t task)
{
    sigset_t wait_set, old_set;
    sigemptyset(&wait_set);
    sigaddset(&wait_set, SIGTERM);
    sigaddset(&wait_set, SIGINT);
    sigaddset(&wait_set, SIGHUP);
    sigaddset(&wait_set, SIGCHLD);
    bool masked = sigprocmask(SIG_BLOCK, &wait_set, &old_set) == 0;
    int status, result = 1;
    for (;;) {
        if (leaving) {
            // The direct child cannot be reused before waitpid succeeds.
            if (kill(-task, SIGKILL) && errno == ESRCH) kill(task, SIGKILL);
        }
        pid_t rc = waitpid(task, &status, masked ? WNOHANG : 0);
        if (rc == task) {
            if (WIFEXITED(status)) result = WEXITSTATUS(status);
            break;
        }
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        int sig = sigwaitinfo(&wait_set, NULL);
        if (sig < 0 && errno != EINTR) {
            sigprocmask(SIG_SETMASK, &old_set, NULL);
            masked = false;
        }
        if (sig > 0 && sig != SIGCHLD) leaving = 1;
    }
    if (masked) sigprocmask(SIG_SETMASK, &old_set, NULL);
    return result;
}

// Closing NETLINK_NETFILTER can hold the kernel commit mutex while it
// waits for old transactions. Do not put a close after every health tick.
// The pidfd reader and its single-use emergency socket remain independent.
static void tick_close(struct pg_tick_io *io)
{
    if (io->inventory.fd>=0) close(io->inventory.fd);
    if (io->permit.fd>=0) close(io->permit.fd);
    *io=(struct pg_tick_io){.inventory.fd=-1,.permit.fd=-1};
}

static void tick_begin(struct pg_tick_io *io, enum role r)
{
    if (io->limit>UINT32_MAX-PG_TICK_SPAN) tick_close(io);
    io->scope=r==BEAT ? PG_HEARTBEAT : PG_HEALTH;
    io->inventory.serial=io->permit.serial=io->limit;
    io->limit+=PG_TICK_SPAN;
    if (io->inventory.fd<0)
        io->inventory.fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_NETFILTER);
    if (io->permit.fd<0)
        io->permit.fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_NETFILTER);
}

// Only the serial runner can keep pristine read contexts across workers.
// Activate them after a successful policy read, never for the supervisor.
static void tick_queries(lua_State *L, bool enable)
{
    lua_getfield(L,LUA_REGISTRYINDEX,PG_TICK_QUERIES);
    if (!lua_iscfunction(L,-1)) { lua_pop(L,1); return; }
    lua_pushboolean(L,enable);
    if (lua_pcall(L,1,0,0)) lua_pop(L,1);
}

static int dispatch(lua_State *L, enum role r, struct pg_tick_io *io)
{
    if (r!=SUPERVISOR) {
        if (io->limit>UINT32_MAX-PG_TICK_SPAN) tick_queries(L,false);
        tick_begin(io,r);
    }
    pid_t parent = getpid(), task = fork();
    if (task < 0) return 1;
    if (task == 0) {
        child_init(parent, SIGKILL);
        // The worker and its gate descendants must retain this lock even
        // after the runner is killed. Use the original inode and lock order.
        int fd = open(roles[r].lock, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0600);
        if (fd < 0) _exit(1);
        if (flock(fd, LOCK_EX | LOCK_NB)) _exit(errno == EWOULDBLOCK ? 75 : 1);
        if (stopped()) _exit(75);
        struct pg_tick_io *child=NULL;
        if (r!=SUPERVISOR) {
            child=lua_newuserdata(L,sizeof(*child));
            *child=*io;
            child->worker=getpid();
            lua_setfield(L,LUA_REGISTRYINDEX,PG_TICK_IO);
        }
        if (lua_pcall(L, 0, 0, 0)) {
            syslog(LOG_ERR, "Proxy Guard %s worker failed", roles[r].name);
            _exit(1);
        }
        // A failed transaction can leave an unread kernel reply. Drop
        // the parent's copies as well, even if Lua recovered on a fresh fd.
        if (child && child->failed) _exit(76);
        _exit(child && child->warm_queries ? 77 : 0);
    }
    int rc=child_status(task);
    if (r!=SUPERVISOR && rc==77) {
        if (io->inventory.fd>=0 && io->permit.fd>=0) tick_queries(L,true);
        return 0;
    }
    if (rc && rc!=75) {
        if (r!=SUPERVISOR) tick_queries(L,false);
        tick_close(io);
    }
    return rc==76 ? 0 : rc;
}

struct path_task {
    pid_t pid;
    char epoch[37];
    int64_t obsolete;
    bool terminating;
};

static void reap(pid_t *pid)
{
    if (*pid <= 0) return;
    pid_t done = waitpid(*pid, NULL, WNOHANG);
    if (done == *pid || (done < 0 && errno == ECHILD)) *pid = 0;
}

// A request always starts with the policy epoch. Ignore changes in
// counters and DNS memberships within one epoch, even on slow routers.
static bool requested_epoch(bool watch, char epoch[37])
{
    char text[1024];
    const char *path = watch ? PG_RUN "pw-watch-request" : PG_RUN "pw-full-request";
    if (pg_read(path, text, sizeof(text)) < 37 || text[36] != '\n' ||
        strspn(text, "0123456789abcdef-") != 36) return false;
    memcpy(epoch, text, 36);
    epoch[36] = '\0';
    return true;
}

// Only target a child that we forked and have not reaped. It creates
// its own process group before exec, including any private FIFO helpers.
static void signal_task(pid_t pid, int sig)
{
    if (getpgid(pid) != pid || kill(-pid, sig)) kill(pid, sig);
}

static void maintain(struct path_task *task, bool watch)
{
    char epoch[37];
    reap(&task->pid);
    bool requested = requested_epoch(watch, epoch);
    if (task->pid) {
        // An old reader or audit can be stuck during PassWall reload.
        // Give it time to exit normally. Never wait synchronously here:
        // the other helper and supervision must continue to make progress.
        if (!task->terminating && (!requested || !strcmp(epoch, task->epoch))) {
            task->obsolete = 0;
            return;
        }
        int64_t now = pg_ms(CLOCK_BOOTTIME);
        if (now <= 0) return;
        if (!task->obsolete) task->obsolete = now;
        if (now - task->obsolete >= (task->terminating ? 1000 : 2000)) {
            signal_task(task->pid, task->terminating ? SIGKILL : SIGTERM);
            task->terminating = true;
            task->obsolete = now;
        }
        return;
    }
    *task = (struct path_task){0};
    if (!requested) return;
    pid_t parent = getpid(), child = fork();
    if (child > 0) {
        task->pid = child;
        memcpy(task->epoch, epoch, sizeof(epoch));
        return;
    }
    if (child < 0) return;
    child_init(parent, SIGTERM);
    if (watch) {
        char buf[32];
        snprintf(buf, sizeof(buf), "%d", parent);
        execl("/bin/sh", "sh", PG_LIB "passwall-events.sh", buf, epoch, (char *)NULL);
    } else {
        execl("/usr/bin/ucode", "ucode", PG_LIB "passwall-path-sync.uc", "requested", epoch, (char *)NULL);
    }
    _exit(1);
}

static void finish_subtask(pid_t pid)
{
    if (pid <= 0) return;
    signal_task(pid, SIGTERM);
    for (int i = 0; i < 50; ++i) {
        reap(&pid);
        if (!pid) return;
        usleep(20000);
    }
    signal_task(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
}

static int directory_watches(const char *config, const char *runtime, int *cfg)
{
    const unsigned events = IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE |
                            IN_CREATE | IN_DELETE_SELF | IN_MOVE_SELF;
    int fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    if (fd < 0) return -1;
    *cfg = inotify_add_watch(fd, config, events);
    if (*cfg >= 0 && inotify_add_watch(fd, runtime, events) >= 0) return fd;
    close(fd);
    return -1;
}

static int run(enum role r)
{
    lua_State *L = prepare(r);
    if (!L) return 1;
    int in = -1, cfg = -1;
    bool watch = false;
    int64_t retry_watch = 0;
    int nf = r == MAIN ? changes(false) : -1;
    int timer = timerfd_create(CLOCK_BOOTTIME, TFD_CLOEXEC | TFD_NONBLOCK);
    char pidfile[128], pid[32];
    snprintf(pidfile, sizeof(pidfile), PG_RUN "%s.pid", roles[r].name);
    snprintf(pid, sizeof(pid), "%ld\n", (long)getpid());
    if (!pg_write(pidfile, pid, strlen(pid))) return 1;
    int bad = 0;
    struct pg_tick_io io={.inventory.fd=-1,.permit.fd=-1};
    struct path_task reader = {0}, full = {0};
    while (!stopped()) {
        if (r == SUPERVISOR) {
            maintain(&reader, true);
            maintain(&full, false);
        }
        // Rebind both directories before sampling the current state. Failed
        // binds keep the existing polling fallback and a bounded retry rate.
        if (!watch && pg_ms(CLOCK_BOOTTIME) >= retry_watch) {
            if (in >= 0) close(in);
            in = directory_watches("/etc/config", PG_RUN, &cfg);
            watch = in >= 0;
            retry_watch = watch ? 0 : pg_ms(CLOCK_BOOTTIME) + 5000;
        }
        int rc = dispatch(L, r, &io);
        if (stopped()) break;
        if (rc && rc != 75 && ++bad >= 3 && r == SUPERVISOR) break;
        if (!rc) bad = 0;
        bool idle = false;
        int delay = delay_ms(L, r, rc, watch, nf >= 0, &idle);
        if ((reader.obsolete || full.obsolete) && delay > 250) delay = 250;
        int64_t start = pg_ms(CLOCK_BOOTTIME);
        int64_t end = start + delay;
        for (;;) {
            int64_t now = pg_ms(CLOCK_BOOTTIME);
            if (now >= end || stopped()) break;
            if (timer >= 0) {
                struct itimerspec spec = { .it_value = {end / 1000, (end % 1000) * 1000000} };
                if (timerfd_settime(timer, TFD_TIMER_ABSTIME, &spec, NULL)) {
                    close(timer); timer = -1;
                }
            }
            struct pollfd fds[] = { {in,POLLIN,0}, {nf,POLLIN,0}, {timer,POLLIN,0} };
            int n = poll(fds, 3, (int)(end - now));
            if (n < 0) { if (errno == EINTR) continue; goto done; }
            if (!n || fds[2].revents) break;
            bool wake = false;
            if (in >= 0 && fds[0].revents) {
                wake = notifications(in,cfg,r,&watch);
                if (fds[0].revents & (POLLERR | POLLNVAL | POLLHUP)) {
                    close(in); in = -1; watch = false; wake = true;
                }
            }
            if (nf >= 0 && fds[1].revents) {
                if (firewall_events(nf,idle)) wake = true;
                if (fds[1].revents & (POLLHUP | POLLNVAL)) { close(nf); nf = -1; }
            }
            if (wake) {
                // Coalesce a grant and its receipt, and bound event storms.
                int64_t soon = pg_ms(CLOCK_BOOTTIME) + (r == MAIN && delay > 1000 ? 160 : 75);
                if (soon < start + 200) soon = start + 200;
                if (soon < end) end = soon;
            }
        }
    }
done:
    finish_subtask(reader.pid);
    finish_subtask(full.pid);
    if (r!=SUPERVISOR) tick_queries(L,false);
    tick_close(&io);
    if (timer >= 0) close(timer);
    if (nf >= 0) close(nf);
    if (in >= 0) close(in);
    lua_close(L);
    return stopped() ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    umask(077);
    if (!strcmp(argv[1], "watch-passwall") || !strcmp(argv[1], "watch-passwall2")) {
        pid_t owner = getppid();
        if (owner <= 1 || prctl(PR_SET_PDEATHSIG, SIGTERM) || getppid() != owner) return 1;
        int fd = changes(true);
        if (fd < 0) return 1;
        int rc = pg_watch_events(fd, argv[1] + sizeof("watch-") - 1);
        close(fd);
        return rc;
    }
    if (!strcmp(argv[1], "check")) {
        for (int r=0; r<ROLES; ++r) {
            lua_State *L = prepare(r);
            if (!L) return 1;
            lua_close(L);
        }
        puts(PG_VERSION);
        return 0;
    }
    struct sigaction sa = { .sa_handler = terminate };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    signal(SIGCHLD, SIG_DFL);
    signal(SIGPIPE, SIG_IGN);
    for (int i=0; i<ROLES; ++i)
        if (!strcmp(argv[1], roles[i].name)) return run(i);
    return 2;
}
