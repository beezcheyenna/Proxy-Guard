// SPDX-License-Identifier: MIT
#include "pg.h"
#include "proc-socket.h"
#include "pidwatch.h"
#include <ucode/module.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include "lease-watch.h"

// Short ucode strings may be stored inline in the value pointer itself.
#define string_arg(value) checked_string(&(uc_value_t *){ (value) })
static const char *checked_string(uc_value_t **holder)
{
    uc_value_t *s = *holder;
    if (ucv_type(s) != UC_STRING) return NULL;
    const char *v = ucv_string_get(*holder);
    return v && strlen(v) == ucv_string_length(s) ? v : NULL;
}

static bool prefix(const char *s, const char *p)
{
    return !strncmp(s,p,strlen(p));
}

static bool candidate(const char *name, const char *exe)
{
    if (!strcmp(name,"passwall")) return prefix(exe,"/tmp/etc/passwall/bin/");
    if (!strcmp(name,"smartdns")) return prefix(exe,"/tmp/etc/passwall/bin/") || strstr(exe,"smartdns");
    if (!strcmp(name,"passwall2")) return prefix(exe,"/tmp/etc/passwall2/bin/");
    if (!strcmp(name,"nikki")) return !strcmp(exe,"/usr/bin/mihomo");
    if (!strcmp(name,"homeproxy")) return !strcmp(exe,"/usr/bin/sing-box");
    if (!strcmp(name,"openclash"))
        return prefix(exe,"/etc/openclash/") || prefix(exe,"/tmp/etc/openclash/");
    return false;
}

// argv is a discovery hint only. Require kernel credentials and the
// backing executable before a process can represent a client or a core.
static bool service_identity(pid_t pid, bool *privileged)
{
    char path[64], status[8192];
    struct stat st;
    snprintf(path,sizeof(path),"/proc/%d/exe",pid);
    if (stat(path,&st) || !S_ISREG(st.st_mode) || st.st_uid ||
        (st.st_mode & (S_IWGRP|S_IWOTH))) return false;
    snprintf(path,sizeof(path),"/proc/%d/status",pid);
    if (pg_read(path,status,sizeof(status))<=0) return false;
    const char *uid=strstr(status,"\nUid:");
    unsigned real,effective,saved,fs;
    if (!uid || sscanf(uid,"\nUid: %u %u %u %u",&real,&effective,&saved,&fs)!=4) return false;
    *privileged=!(real || effective || saved || fs);
    return true;
}

static uc_value_t *processes(uc_vm_t *vm, size_t nargs)
{
    const char *name = string_arg(uc_fn_arg(0));
    uc_value_t *rows = ucv_array_new(vm);
    if (!name) return rows;
    const char *script=pw_script(name);
    pw_manager=(struct pw_id){0};
    DIR *d = opendir("/proc");
    if (!d) return rows;
    struct dirent *ent;
    char path[64], real[PATH_MAX], text[32769];
    while ((ent = readdir(d))) {
        char *end;
        long pid = strtol(ent->d_name,&end,10);
        if (*end || pid <= 1 || pid > INT_MAX) continue;
        snprintf(path,sizeof(path),"/proc/%ld/cmdline",pid);
        ssize_t n = pg_read(path,text,sizeof(text));
        if (n<=0) continue;
        size_t skip=strlen(text)+1;
        bool manager=script && pw_shell(text) && skip<(size_t)n && !strcmp(text+skip,script);
        if (!manager && !candidate(name,text)) continue;
        struct pg_proc p, end_proc;
        bool privileged;
        if (!pg_process(pid,&p) || !service_identity(pid,&privileged)) continue;
        if (manager) {
            if (privileged) pw_script_pid(script,pid,text,(size_t)n);
            continue;
        }
        snprintf(path,sizeof(path),"/proc/%ld/exe",pid);
        ssize_t len = readlink(path,real,sizeof(real)-1);
        if (len < 0 || (size_t)len == sizeof(real)-1) continue;
        real[len] = 0;
        // dnsmasq can drop privileges after binding. Keep this exception
        // confined to the installed DNS binary and its DNS role.
        bool helper=!strcmp(real,"/usr/sbin/dnsmasq") || !strcmp(real,"/usr/bin/dnsmasq");
        if ((!privileged && !helper) || !pg_process(pid,&end_proc) ||
            end_proc.start!=p.start) continue;
        uc_value_t *item = ucv_object_new(vm);
        snprintf(path,sizeof(path),"/proc/%ld",pid);
        ucv_object_add(item,"base",ucv_string_new(path));
        ucv_object_add(item,"real",ucv_string_new(real));
        ucv_object_add(item,"dns_only",ucv_boolean_new(helper));
        ucv_object_add(item,"command",ucv_string_new_length(text,n));
        snprintf(path,sizeof(path),"/proc/%d",p.parent);
        ucv_object_add(item,"parent",ucv_string_new(path));
        snprintf(path,sizeof(path),"%llu",p.start);
        ucv_object_add(item,"start",ucv_string_new(path));
        ucv_array_push(rows,item);
    }
    closedir(d);
    return rows;
}

static uc_value_t *sockets(uc_vm_t *vm, size_t nargs)
{
    static const char *const net[] = {"tcp","tcp6","udp","udp6"};
    uint64_t filter = nargs ? ucv_uint64_get(uc_fn_arg(0)) : 0;
    bool endpoints = nargs >= 2 && ucv_boolean_get(uc_fn_arg(1));
    uc_value_t *scope = nargs >= 3 && !endpoints ? uc_fn_arg(2) : NULL;
    uc_value_t *result = ucv_object_new(vm);
    const char *const keys[] = {"tcp","udp","local4","mapped","dual"};
    for (int i=0;i<5;++i)
        ucv_object_add(result,keys[i], i<2 ? ucv_object_new(vm) : ucv_array_new(vm));
    // Reuse one buffer across the four sequential procfs streams. Fewer
    // offset-based resumes also limit omissions during local UDP churn.
    char buffer[16384];
    for (int j = 0; j < (endpoints ? 2 : 4); ++j) {
        uc_value_t *wanted = ucv_type(scope) == UC_OBJECT ? ucv_object_get(scope, keys[j/2], NULL) : NULL;
        if (ucv_type(wanted) == UC_OBJECT && !ucv_object_length(wanted)) continue;
        char path[32], line[1024];
        snprintf(path,sizeof(path),"/proc/net/%s",net[j]);
        FILE *fp = fopen(path,"re");
        if (!fp) continue;
        setvbuf(fp, buffer, _IOFBF, sizeof(buffer));
        while (fgets(line,sizeof(line),fp)) {
            char addr[33], inode[24], portstr[11];
            unsigned port;
            if (!pg_socket_row(line, j < 2, filter, addr, &port, inode)) continue;
            if (nargs >= 4 && ucv_boolean_get(uc_fn_arg(3)) && !pg_root_socket(line)) continue;
            uc_value_t *ids;
            if (endpoints) {
                int cls = 0;
                if (!j && !strcmp(addr,"0100007F")) cls = 2;
                else if (j && !strcmp(addr,"0000000000000000FFFF00000100007F")) cls = 3;
                else if ((!j && !strcmp(addr,"00000000")) ||
                         (j && !strcmp(addr,"00000000000000000000000000000000"))) cls=4;
                if (!cls) continue;
                ids=ucv_object_get(result,keys[cls],NULL);
            } else {
                snprintf(portstr,sizeof(portstr),"%u",port);
                if (ucv_type(wanted) == UC_OBJECT && !ucv_object_get(wanted, portstr, NULL)) continue;
                uc_value_t *dict=ucv_object_get(result,keys[j/2],NULL);
                ids = ucv_object_get(dict,portstr,NULL);
                if (!ids) ucv_object_add(dict,portstr,ids=ucv_array_new(vm));
            }
            ucv_array_push(ids,ucv_string_new(inode));
        }
        fclose(fp);
    }
    return result;
}

// A descriptor on a recycled PID cannot establish continued ownership.
static uc_value_t *socket_owner(uc_vm_t *vm, size_t nargs)
{
    const char *identity = string_arg(uc_fn_arg(0)), *inode = string_arg(uc_fn_arg(1));
    int pid, pos=0;
    unsigned long long start;
    struct pg_proc proc;
    if (!identity || !inode || strlen(inode)>23 ||
        sscanf(identity,"/proc/%d:%llu%n",&pid,&start,&pos)!=2 || identity[pos] ||
        !pg_process(pid,&proc) || proc.start != start) return NULL;
    char dir[64], expected[64], value[80];
    snprintf(dir,sizeof(dir),"/proc/%d/fd",pid);
    snprintf(expected,sizeof(expected),"socket:[%s]",inode);
    DIR *d = opendir(dir);
    if (!d) return NULL;
    struct dirent *e;
    bool found=false;
    for (int i=0; i<32768 && (e=readdir(d)); ++i) {
        if (e->d_name[0]=='.') continue;
        ssize_t n=readlinkat(dirfd(d),e->d_name,value,sizeof(value));
        if (n==(ssize_t)strlen(expected) && !memcmp(expected,value,n)) {
            found=true;
            break;
        }
    }
    closedir(d);
    return ucv_boolean_new(found && pg_process(pid,&proc) && proc.start == start);
}

static bool read_exact(int fd, void *ptr, size_t len, off_t at)
{
    char *p=ptr;
    while (len) {
        ssize_t count=pread(fd,p,len,at);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        p+=count; len-=count; at+=count;
    }
    return true;
}

static uc_value_t *log_chunk(uc_vm_t *vm, size_t nargs)
{
    const char *path = string_arg(uc_fn_arg(0));
    uc_value_t *cursor=uc_fn_arg(1), *anchor=uc_fn_arg(2);
    if (!path || ucv_type(cursor)!=UC_OBJECT || ucv_type(anchor)!=UC_STRING) return NULL;
    struct stat info, before;
    if (lstat(path,&before) || !S_ISREG(before.st_mode)) return NULL;
    int fd = open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd < 0) return NULL;
    char device[64], tail[128], *chunk = NULL;
    uc_value_t *res = NULL;
    if (fstat(fd,&info) || !S_ISREG(info.st_mode) ||
        info.st_dev!=before.st_dev || info.st_ino!=before.st_ino || info.st_size<0) goto done;
    snprintf(device,sizeof(device),"%u:%u",major(info.st_dev),minor(info.st_dev));
    uc_value_t *value = ucv_object_get(cursor,"offset",NULL);
    const char *old_device=string_arg(ucv_object_get(cursor,"device",NULL));
    uint64_t offset = value ? ucv_uint64_get(value) : 0;
    bool reset = value && (ucv_type(value)!=UC_INTEGER || !old_device || strcmp(device,old_device) ||
        info.st_ino!=ucv_uint64_get(ucv_object_get(cursor,"inode",NULL)) ||
        offset>(uint64_t)info.st_size);
    size_t len=ucv_string_length(anchor);
    if (value && !reset && len)
        reset=len>sizeof(tail) || len>offset || !read_exact(fd,tail,len,offset-len) ||
            memcmp(tail,ucv_string_get(anchor),len);
    if (reset) offset=0;
    bool gap=(uint64_t)info.st_size-offset>65536;
    if (gap) offset=info.st_size-65536;
    len=info.st_size-offset;
    chunk=malloc(len+1);
    if (!chunk || !read_exact(fd,chunk,len,offset)) goto done;
    size_t keep=(uint64_t)info.st_size<sizeof(tail) ? (size_t)info.st_size : sizeof(tail);
    if (!read_exact(fd,tail,keep,info.st_size-keep)) goto done;
    res=ucv_object_new(vm);
    ucv_object_add(res,"offset",ucv_uint64_new(info.st_size));
    ucv_object_add(res,"inode",ucv_uint64_new(info.st_ino));
    ucv_object_add(res,"device",ucv_string_new(device));
    ucv_object_add(res,"reset",ucv_boolean_new(reset));
    ucv_object_add(res,"gap",ucv_boolean_new(gap));
    ucv_object_add(res,"chunk",ucv_string_new_length(chunk,len));
    ucv_object_add(res,"anchor",ucv_string_new_length(tail,keep));
done:
    close(fd);
    free(chunk);
    return res;
}

// Publish only after the interpreter, module and independent observation
// loop are ready. A shell PID predating exec is not evidence of readiness.
static uc_value_t *activate(uc_vm_t *vm, size_t nargs)
{
    (void)vm; (void)nargs;
    char pid[32];
    int length=snprintf(pid,sizeof(pid),"%ld\n",(long)getpid());
    return ucv_boolean_new(length>0 && (size_t)length<sizeof(pid) &&
                           pg_write(PG_RUN "fast_watch.pid",pid,(size_t)length));
}

static uc_value_t *session(uc_vm_t *vm, size_t nargs)
{
    char id[PG_SESSION_MAX];
    return pg_session(ucv_boolean_get(uc_fn_arg(0)),id) ? ucv_string_new(id) : NULL;
}

static uc_value_t *uptime(uc_vm_t *vm, size_t nargs)
{
    (void)vm; (void)nargs;
    int64_t ms=pg_ms(CLOCK_BOOTTIME);
    return ms < 0 ? NULL : ucv_int64_new(ms/10*10);
}

static uc_value_t *append(uc_vm_t *vm, size_t nargs)
{
    const char *name=string_arg(uc_fn_arg(0));
    uc_value_t *value=uc_fn_arg(1);
    return ucv_boolean_new(ucv_type(value)==UC_STRING && pg_journal(name,ucv_string_get(value),
        ucv_string_length(value),ucv_uint64_get(uc_fn_arg(2))));
}

static uc_value_t *service_permit(uc_vm_t *vm, size_t nargs)
{
    uc_value_t *names=uc_fn_arg(0), *ttl=uc_fn_arg(1), *continuous=uc_fn_arg(2);
    if (ucv_type(names)!=UC_ARRAY || ucv_type(ttl)!=UC_INTEGER ||
        ucv_type(continuous)!=UC_BOOLEAN) return ucv_boolean_new(false);
    struct pg_permit p = { .count=ucv_array_length(names),
                           .continuous=ucv_boolean_get(continuous) };
    int64_t seconds=ucv_int64_get(ttl);
    if (!p.count || p.count>PG_IFACES || seconds<1 || seconds>86400)
        return ucv_boolean_new(false);
    p.seconds=(int)seconds;
    for (size_t i=0; i<p.count; ++i) {
        uc_value_t *s=ucv_array_get(names,i);
        if (ucv_type(s)!=UC_STRING ||
            !pg_permit_name(&p,i,ucv_string_get(s),ucv_string_length(s)))
            return ucv_boolean_new(false);
    }
    if (nargs<4) {
        lease_stop();
        lease_disconnect();
        return ucv_boolean_new(pg_permit(PG_SERVICE,&p));
    }
    uc_value_t *handle=uc_fn_arg(4);
    uint64_t instance=ucv_type(handle)==UC_INTEGER ? ucv_uint64_get(handle) : 0;
    return ucv_boolean_new(lease_grant(&p,ucv_boolean_get(uc_fn_arg(3)),instance));
}

static uc_value_t *pid_bind(uc_vm_t *vm, size_t nargs)
{
    const char *name=string_arg(uc_fn_arg(0));
    if (!name) { lease_stop(); lease_disconnect(); }
    int previous_error=pw_error;
    unsigned exits=pw_sync(name,string_arg(uc_fn_arg(1)),string_arg(uc_fn_arg(2)));
    int cores=0, managers=0;
    for (size_t i=0;i<pw_count;i++) if (pw_slots[i].fd>=0) {
        if (pw_slots[i].role==PW_CORE) cores++;
        else managers++;
    }
    uc_value_t *result=ucv_object_new(vm);
    ucv_object_add(result,"exits",ucv_int64_new(exits));
    ucv_object_add(result,"cores",ucv_int64_new(cores));
    ucv_object_add(result,"managers",ucv_int64_new(managers));
    // Only the main thread changes these snapshot counts, after join.
    ucv_object_add(result,"exit_flags",ucv_int64_new(active_watch->early.count));
    ucv_object_add(result,"tunnels",ucv_int64_new(active_watch->count ? active_watch->early.nlinks : 0));
    ucv_object_add(result,"error",ucv_int64_new(pw_error ? pw_error : previous_error));
    return result;
}

static uc_value_t *pid_wait(uc_vm_t *vm, size_t nargs)
{
    (void)vm;
    int64_t ms=ucv_int64_get(uc_fn_arg(0));
    return ucv_int64_new(pw_poll(ms>=0 && ms<=1000 ? (int)ms : 0));
}

static uc_value_t *service_revoke(uc_vm_t *vm, size_t nargs)
{
    (void)vm; (void)nargs;
    lease_stop();
    bool ok=pg_service_revoke();
    lease_disconnect();
    return ucv_boolean_new(ok);
}

void uc_module_init(uc_vm_t *vm, uc_value_t *scope)
{
    (void)vm;
    static const uc_function_list_t fns[] = {
        { "pid_bind", pid_bind }, { "pid_wait", pid_wait }, { "service_revoke", service_revoke },
        { "processes", processes }, { "sockets", sockets }, { "socket_owner", socket_owner },
        { "log_chunk", log_chunk }, { "session", session }, { "uptime_ms", uptime },
        { "append", append }, { "service_permit", service_permit }, { "activate", activate }
    };
    uc_function_list_register(scope,fns);
    ucv_object_add(scope,"version",ucv_string_new(PG_VERSION));
}
