// SPDX-License-Identifier: MIT
#include "pg.h"
#include <lua.h>
#include <lauxlib.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <poll.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

void pg_net_register(lua_State *L);
int pg_signature(lua_State *L);

static int uptime(lua_State *L)
{
    int64_t ms = pg_ms(CLOCK_BOOTTIME);
    if (ms < 0) return luaL_error(L,"uptime unavailable");
    // Match the centisecond precision used by fast-watch and old snapshots.
    lua_pushnumber(L, (ms / 10) / 100.0);
    return 1;
}

static int session(lua_State *L)
{
    char id[PG_SESSION_MAX];
    if (!pg_session(lua_toboolean(L,1), id)) return 0;
    lua_pushstring(L,id);
    return 1;
}

static int invalidate_session(lua_State *L)
{
    char token[40];
    ssize_t len=pg_read("/proc/sys/kernel/random/uuid",token,sizeof(token));
    lua_pushboolean(L,len>=36 && strspn(token,"0123456789abcdef-")==36 &&
                    pg_write(PG_RUN "native-loss",token,36));
    return 1;
}

static int append(lua_State *L)
{
    const char *name = luaL_checkstring(L,1);
    size_t len;
    const char *buf = luaL_checklstring(L,2,&len);
    int limit = luaL_checkint(L,3);
    lua_pushboolean(L, limit > 0 && pg_journal(name, buf, len, (size_t)limit));
    return 1;
}

static int mirror(lua_State *L)
{
    const char *level = luaL_checkstring(L,1);
    const char *message = luaL_checkstring(L,2);
    int priority = !strcmp(level, "err") ? LOG_ERR : !strcmp(level, "warning") ?
        LOG_WARNING : !strcmp(level, "debug") ? LOG_DEBUG : LOG_NOTICE;
    openlog("proxy-guard", LOG_NDELAY, LOG_DAEMON);
    syslog(priority, "%s", message);
    closelog();
    return 0;
}

static void number(lua_State *L, const char *key, double v)
{
    lua_pushnumber(L,v); lua_setfield(L,-2,key);
}

static unsigned long rss(pid_t pid)
{
    char path[64], buf[8192];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    if (pg_read(path, buf, sizeof(buf)) < 1) return 0;
    char *v = strstr(buf, "\nVmRSS:");
    return v ? strtoul(v + 7, NULL, 10) : 0;
}

struct sample {
    struct pg_proc proc;
    bool included;
};

// Sorted once per sample so descendant discovery never scans all possible
// parents for each process on a busy router.
static int compare_pid(const void *a, const void *b)
{
    pid_t left = ((const struct sample *)a)->proc.pid;
    pid_t right = ((const struct sample *)b)->proc.pid;
    return (left > right) - (left < right);
}

static bool is_child(const struct sample *rows, size_t n, pid_t ppid)
{
    struct sample key = { .proc.pid = ppid };
    const struct sample *row = bsearch(&key, rows, n, sizeof(*rows), compare_pid);
    return row && row->included;
}

static int resources(lua_State *L)
{
    static const char *const roles[] = { "daemon", "fast_watch", "heartbeat_watch", "supervisor" };
    static const char *const logs[] = { "events", "checks", "fast-events",
        "supervision-events", "heartbeat-events", "api-events", "diagnostic-events" };
    struct pg_proc roots[4];
    int nr = 0;
    char identity[160] = {0};
    size_t pos = 0;
    unsigned long long ticks = 0, kb = 0, log_bytes = 0;
    for (size_t i=0; i<4; ++i) {
        if (!pg_role(roles[i], &roots[nr])) continue;
        int n = snprintf(identity + pos, sizeof(identity) - pos, "%s%d:%llu",
                         nr ? "," : "", roots[nr].pid, roots[nr].start);
        if (n < 0 || (size_t)n >= sizeof(identity) - pos) return 0;
        pos += n;
        nr++;
    }

    DIR *d = opendir("/proc");
    if (!d) return 0;
    size_t size = 128, count = 0, matched = 0;
    struct sample *rows = malloc(size*sizeof(*rows));
    struct dirent *e;
    while (rows && (e = readdir(d)) != NULL) {
        char *end;
        long pid = strtol(e->d_name,&end,10);
        if (*end || pid <= 0 || pid > INT_MAX) continue;
        if (count == size) {
            if (size == 65536) break;
            size *= 2;
            struct sample *larger = realloc(rows,size*sizeof(*rows));
            if (!larger) { free(rows); rows = NULL; break; }
            rows = larger;
        }
        struct sample *entry = &rows[count];
        if (!pg_process((pid_t)pid,&entry->proc)) continue;
        entry->included = false;
        for (int j=0; j<nr; ++j) {
            if (roots[j].pid == pid && roots[j].start == entry->proc.start) {
                entry->included = true;
                break;
            }
        }
        count++;
    }
    closedir(d);
    if (!rows) return 0;
    qsort(rows, count, sizeof(*rows), compare_pid);
    // /proc/PID/task/PID/children is optional. Traverse only selected subtrees.
    for (size_t depth=0; depth<16; ++depth) {
        bool changed = false;
        for (size_t i=0; i<count; ++i) {
            if (rows[i].included || rows[i].proc.parent <= 1) continue;
            if (is_child(rows,count,rows[i].proc.parent)) {
                rows[i].included = true;
                changed = true;
            }
        }
        if (!changed) break;
    }
    for (size_t i=0; i<count; ++i) if (rows[i].included) {
        ticks += rows[i].proc.ticks;
        kb += rss(rows[i].proc.pid);
        matched++;
    }
    free(rows);
    for (size_t i = 0; i<sizeof(logs)/sizeof(*logs); ++i) {
        for (int b=0;b<2;b++) {
            char name[160];
            struct stat st;
            snprintf(name,sizeof(name), PG_RUN "%s.jsonl%s",logs[i],b?".1":"");
            if (lstat(name,&st)==0 && S_ISREG(st.st_mode)) log_bytes += st.st_size;
        }
    }
    lua_newtable(L);
    lua_pushstring(L,identity); lua_setfield(L,-2,"identity");
    number(L,"process_count",matched);
    number(L,"rss_kib",kb);
    number(L,"cpu_ticks",ticks);
    number(L,"log_bytes",log_bytes);
    return 1;
}

// libnftables is supplied with nftables-json. Keep the established JSON
// validator and CLI query for images which don't export the library ABI.
// This interface is read-only: callers cannot submit arbitrary nft commands.
struct nft_ctx;
struct nft_api {
    void *handle;
    struct nft_ctx *(*create)(uint32_t);
    void (*destroy)(struct nft_ctx *);
    void (*flags)(struct nft_ctx *,unsigned int);
    int (*out)(struct nft_ctx *);
    int (*err)(struct nft_ctx *);
    int (*exec)(struct nft_ctx *,const char *);
    const char *(*buffer)(struct nft_ctx *);
};

static bool load_nft(struct nft_api *n)
{
    if (n->handle) return true;
    // json-c and Jansson both define json_object_iter_next with incompatible
    // signatures. Do not enter nftables in a host that exports either globally.
    if (dlsym(RTLD_DEFAULT,"json_object_iter_next")) return false;
    void *so = dlopen("libnftables.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!so) return false;
#define LOAD(member, function) do { \
    n->member = dlsym(so, #function); \
    if (!n->member) { dlclose(so); return false; } \
} while (0)
    LOAD(create,nft_ctx_new);
    LOAD(destroy,nft_ctx_free);
    LOAD(flags,nft_ctx_output_set_flags);
    LOAD(out,nft_ctx_buffer_output);
    LOAD(err,nft_ctx_buffer_error);
    LOAD(exec,nft_run_cmd_from_buffer);
    LOAD(buffer,nft_ctx_get_output_buffer);
#undef LOAD
    n->handle = so;
    return true;
}

// Other callers (including LuCI and CLI processes) have no tick context.
// Never lend a channel to a descendant or another permission scope.
static struct pg_tick_io *tick_io(lua_State *L)
{
    lua_getfield(L,LUA_REGISTRYINDEX,PG_TICK_IO);
    struct pg_tick_io *io = lua_type(L,-1)==LUA_TUSERDATA &&
        lua_objlen(L,-1)==sizeof(*io) ? lua_touserdata(L,-1) : NULL;
    lua_pop(L,1);
    return io && io->worker==getpid() && !io->failed && io->limit>=PG_TICK_SPAN ? io : NULL;
}

static int inventory(lua_State *L)
{
    struct pg_inventory v;
    bool flows=lua_toboolean(L,1);
    struct pg_tick_io *io=tick_io(L);
    if (io && io->inventory.fd>=0 && io->inventory.serial<=io->limit-2) {
        if (!pg_inventory_query(&v,flows,&io->inventory)) {
            io->failed=true;
            return 0;
        }
    } else if (!pg_inventory(&v,flows)) return 0;
    lua_createtable(L,0,4);
    lua_pushboolean(L,v.update); lua_setfield(L,-2,"update");
    if (flows) { lua_pushboolean(L,v.offload); lua_setfield(L,-2,"offload"); }
    if (v.path) {
        lua_pushboolean(L,true); lua_setfield(L,-2,"passwall_path");
        lua_pushnumber(L,v.path); lua_setfield(L,-2,"path_instance");
    }
    lua_pushboolean(L,v.main!=0);
    if (v.main) lua_pushnumber(L,v.main); else lua_pushnil(L);
    return 3;
}

// Every worker gets a private, never-used copy of each context. Only the
// socket survives in the runner. A context is used for exactly one dump per
// fork, so neither cached rules nor expiring set elements can cross reads.
static struct nft_api nftlib;
static struct {
    pid_t owner;
    unsigned count;
    struct { struct nft_ctx *ctx; int fd; } slots[4];
} queries;

static bool quiet_socket(int fd)
{
    struct pollfd p = { .fd=fd, .events=POLLIN };
    return poll(&p,1,0)==0;
}

// libnftables has no public descriptor accessor. The single-threaded
// runner can verify the first free fd around nft_ctx_new(). If this
// convention changes, keep the original one-shot reader.
static int nft_channels(lua_State *L)
{
    if (queries.owner && queries.owner!=getpid()) return 0;
    while (queries.count) nftlib.destroy(queries.slots[--queries.count].ctx);
    queries.owner=0;
    if (!lua_toboolean(L,1) || !load_nft(&nftlib)) return 0;
    queries.owner=getpid();
    for (unsigned i=0; i<sizeof(queries.slots)/sizeof(queries.slots[0]); ++i) {
        int fd=fcntl(STDERR_FILENO,F_DUPFD_CLOEXEC,3);
        if (fd<0) break;
        close(fd);
        struct nft_ctx *ctx=nftlib.create(0);
        if (!ctx) break;
        int domain=0, protocol=0;
        socklen_t size=sizeof(int);
        if (getsockopt(fd,SOL_SOCKET,SO_DOMAIN,&domain,&size) || domain!=AF_NETLINK ||
            getsockopt(fd,SOL_SOCKET,SO_PROTOCOL,&protocol,&size) || protocol!=NETLINK_NETFILTER ||
            fcntl(fd,F_SETFD,FD_CLOEXEC) || !quiet_socket(fd)) {
            nftlib.destroy(ctx);
            break;
        }
        queries.slots[i].ctx=ctx;
        queries.slots[i].fd=fd;
        ++queries.count;
    }
    return 0;
}

static int nft_query(lua_State *L)
{
    const char *name = luaL_checkstring(L,1);
    const char *query = !strcmp(name,"tables") ? "list tables\n" :
                        !strcmp(name,"flows") ? "list flowtables\n" :
                        !strcmp(name,"policy") ? "list table inet proxy_guard\n" : NULL;
    if (!query) return luaL_error(L,"invalid query");
    if (!load_nft(&nftlib)) return 0;
    struct pg_tick_io *io=!strcmp(name,"policy") ? tick_io(L) : NULL;
    struct nft_ctx *ctx;
    int fd=-1;
    if (io && queries.count && queries.owner==getppid()) {
        unsigned i=--queries.count;
        ctx=queries.slots[i].ctx;
        fd=queries.slots[i].fd;
        // No previous or partial response may be mistaken for this dump.
        io->failed=true;
        if (!quiet_socket(fd)) { nftlib.destroy(ctx); return 0; }
    } else {
        ctx=nftlib.create(0);
        if (!ctx) return 0;
    }
    nftlib.flags(ctx,1U << 4); // NFT_CTX_OUTPUT_JSON
    if (nftlib.out(ctx) || nftlib.err(ctx)) { nftlib.destroy(ctx); return 0; }
    const char *tz = getenv("TZ");
    char *previous = tz ? strdup(tz) : NULL;
    if ((tz && !previous) || setenv("TZ","UTC0",1)) {
        free(previous); nftlib.destroy(ctx); return 0;
    }
    tzset();
    int result = nftlib.exec(ctx,query);
    if (previous) { setenv("TZ",previous,1); free(previous); }
    else unsetenv("TZ");
    tzset();
    const char *data = result ? NULL : nftlib.buffer(ctx);
    if (data && *data && strlen(data) <= 4*1024*1024 && (fd<0 || quiet_socket(fd))) {
        lua_pushstring(L,data);
        if (fd>=0) io->failed=false;
        else if (io && !queries.owner) io->warm_queries=true;
    } else lua_pushnil(L);
    nftlib.destroy(ctx);
    return 1;
}

// A gate commits only under the shared system firewall lock. Keep the fd
// open across exec for a pending nft transaction, including on parent death.
static unsigned int lock_depth;
static int with_firewall(lua_State *L)
{
    luaL_checktype(L, 1, LUA_TFUNCTION);
    lua_settop(L, 1);
    int fd = open("/var/run/fw4.lock", O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    if (fd < 0) return luaL_error(L, "cannot open firewall lock");
    if (flock(fd, LOCK_SH | LOCK_NB)) {
        int busy = errno == EWOULDBLOCK;
        close(fd);
        if (!busy) return luaL_error(L,"cannot acquire firewall lock");
        lua_pushnil(L);
        return 1;
    }
    ++lock_depth;
    int rc = lua_pcall(L, 0, 1, 0);
    --lock_depth;
    close(fd);
    if (rc) return lua_error(L);
    if (!lua_istable(L,-1)) return luaL_error(L,"missing gate result");
    return 1;
}

static int permit(lua_State *L)
{
    struct pg_permit p = {0};
    lua_Number ttl = luaL_checknumber(L,3);
    if (!lock_depth || !lua_isboolean(L,1) || !lua_istable(L,2) ||
        !(ttl>=1 && ttl<=86400) || (int)ttl!=ttl)
        return luaL_error(L,"invalid permit transaction");
    p.seconds=(int)ttl;
    p.count=lua_objlen(L,2);
    if (!p.count || p.count>PG_IFACES) return luaL_error(L,"invalid interface count");
    for (size_t i=0; i<p.count; ++i) {
        lua_rawgeti(L,2,i+1);
        size_t len=0;
        const char *name=lua_type(L,-1)==LUA_TSTRING ? lua_tolstring(L,-1,&len) : NULL;
        if (!pg_permit_name(&p,i,name,len)) return luaL_error(L,"invalid interface");
        lua_pop(L,1);
    }
    enum pg_set scope=lua_toboolean(L,1) ? PG_HEARTBEAT : PG_HEALTH;
    struct pg_tick_io *io=tick_io(L);
    if (io && io->scope==scope && io->permit.fd>=0 && io->permit.serial<=io->limit-8) {
        bool ok=pg_tick_permit(scope,&p,&io->permit);
        if (!ok) io->failed=true;
        lua_pushboolean(L,ok);
    } else {
        lua_pushboolean(L,pg_permit(scope,&p));
    }
    return 1;
}

int luaopen_proxy_guard_native(lua_State *L)
{
    static const luaL_Reg api[] = {
        { "signature", pg_signature }, { "uptime", uptime }, { "session", session }, { "append", append },
        { "invalidate_session", invalidate_session },
        { "mirror", mirror }, { "resources", resources }, { "nft_query", nft_query }, { "inventory", inventory },
        { "with_firewall", with_firewall }, { "permit", permit },
        { NULL, NULL }
    };
    lua_pushcfunction(L,nft_channels);
    lua_setfield(L,LUA_REGISTRYINDEX,PG_TICK_QUERIES);
    lua_newtable(L);
    luaL_register(L,NULL,api);
    lua_pushliteral(L,PG_VERSION); lua_setfield(L,-2,"version");
    pg_net_register(L);
    return 1;
}
