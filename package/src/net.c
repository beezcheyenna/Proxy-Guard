/* SPDX-License-Identifier: MIT */
#include "net.h"
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef PG_NET_RUNTIME
#define PG_NET_RUNTIME "/var/run/proxy-guard"
#endif

void pg_net_register(lua_State *L)
{
    lua_pushcfunction(L, pg_net_https);
    lua_setfield(L, -2, "https_batch");
    lua_pushcfunction(L, pg_net_udp);
    lua_setfield(L, -2, "udp_probe");
    lua_pushcfunction(L, pg_net_valid_dns);
    lua_setfield(L, -2, "valid_dns");
}

int64_t pg_net_now(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0)
        return -1;
    return ts.tv_sec * INT64_C(1000000000) + ts.tv_nsec;
}

void pg_net_clear(void *data, size_t size)
{
    volatile unsigned char *p = data;
    while (size--)
        *p++ = 0;
}

const char *pg_net_string(lua_State *L, int index, const char *key)
{
    lua_pushstring(L, key);
    lua_rawget(L, index);
    const char *s = lua_type(L, -1) == LUA_TSTRING ? lua_tostring(L, -1) : NULL;
    if (s && strlen(s) != lua_objlen(L, -1))
        s = NULL;
    lua_pop(L, 1);
    return s;
}

int pg_net_number(lua_State *L, int index, const char *key, int limit)
{
    lua_pushstring(L, key);
    lua_rawget(L, index);
    lua_Number value = lua_type(L, -1) == LUA_TNUMBER ? lua_tonumber(L, -1) : 0;
    lua_pop(L, 1);
    return value >= 1 && value <= limit && value == (int)value ? (int)value : 0;
}

void pg_net_set(lua_State *L, const char *key, int value)
{
    lua_pushinteger(L, value);
    lua_setfield(L, -2, key);
}

static bool credential(struct json_object *obj, const char *key, char *dest)
{
    struct json_object *field = NULL;
    if (!json_object_object_get_ex(obj, key, &field) ||
        !json_object_is_type(field, json_type_string))
        return false;
    const char *value = json_object_get_string(field);
    size_t len = json_object_get_string_len(field);
    if (!value || len > 255)
        return false;
    for (size_t i = 0; i < len; i++)
        if ((unsigned char)value[i] < 32 || value[i] == 127)
            return false;
    memcpy(dest, value, len + 1);
    return true;
}

static bool read_auth(const char *file, struct pg_proxy *proxy)
{
    const char prefix[] = PG_NET_RUNTIME "/socks-";
    if (strncmp(file, prefix, sizeof(prefix)-1))
        return false;
    const char *client = file + sizeof(prefix)-1;
    size_t n = strspn(client, "abcdefghijklmnopqrstuvwxyz0123456789");
    char suffix[24];
    snprintf(suffix, sizeof(suffix), "-%d.json", proxy->port);
    if (!n || strcmp(client+n, suffix))
        return false;

    int fd = open(file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return false;
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
              st.st_uid == geteuid() && !(st.st_mode & 0077);
    char buffer[2049];
    size_t used = 0;
    while (ok && used < sizeof(buffer)) {
        ssize_t count = read(fd, buffer+used, sizeof(buffer)-used);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            ok = count == 0;
            break;
        }
        used += count;
    }
    close(fd);

    ok = ok && used && used < sizeof(buffer) && !memchr(buffer, 0, used);
    if (ok) {
        struct json_tokener *tok = json_tokener_new_ex(4);
        if (tok) {
            json_tokener_set_flags(tok, JSON_TOKENER_STRICT);
            buffer[used] = 0;
            struct json_object *obj = json_tokener_parse_ex(tok, buffer, used+1);
            ok = json_tokener_get_error(tok) == json_tokener_success &&
                 json_object_is_type(obj, json_type_object) &&
                 credential(obj, "username", proxy->username) && proxy->username[0] &&
                 credential(obj, "password", proxy->password);
            json_object_put(obj);
            json_tokener_free(tok);
        } else {
            ok = false;
        }
    }
    pg_net_clear(buffer, sizeof(buffer));
    return ok;
}

bool pg_net_proxy(lua_State *L, int index, struct pg_proxy *proxy)
{
    proxy->port = pg_net_number(L, index, "socks_port", 65535);
    if (!proxy->port)
        return false;
    /* An invalid or missing credential must never select unauthenticated mode. */
    lua_pushliteral(L, "_socks_auth_file");
    lua_rawget(L, index);
    bool anonymous = lua_isnil(L, -1);
    lua_pop(L, 1);
    if (anonymous) {
        lua_pushliteral(L, "_socks_curl_file");
        lua_rawget(L, index);
        bool missing = !lua_isnil(L, -1);
        lua_pop(L, 1);
        return !missing;
    }
    const char *file = pg_net_string(L, index, "_socks_auth_file");
    return file && read_auth(file, proxy);
}
