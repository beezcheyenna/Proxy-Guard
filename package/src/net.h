/* SPDX-License-Identifier: MIT */
#ifndef PG_NET_H
#define PG_NET_H

#include <stdbool.h>
#include <stdint.h>
#include <lua.h>
#include <lauxlib.h>

#ifndef PG_NET_RUNTIME
#define PG_NET_RUNTIME "/var/run/proxy-guard"
#endif

#define PG_ECH_LIMIT 1536
struct pg_ech {
    char option[4 + 4 * ((PG_ECH_LIMIT+2)/3) + 1];
    unsigned ttl;
};

struct pg_ech_query {
    unsigned char name[255], key[32];
    size_t length;
    char url[416];
};
bool pg_ech_query(struct pg_ech_query *, const char *, int);
bool pg_ech_config(struct pg_ech *, const unsigned char *, size_t);
bool pg_ech_answer(struct pg_ech *, const struct pg_ech_query *,
                   const unsigned char *, size_t, unsigned);
bool pg_ech_cached(const struct pg_ech_query *, struct pg_ech *);
void pg_ech_cache(const struct pg_ech_query *, const struct pg_ech *);

struct pg_proxy {
    int port;
    char username[256], password[256];
};

void pg_net_register(lua_State *L);
int pg_net_https(lua_State *L);
int pg_net_udp(lua_State *L);
int pg_net_valid_dns(lua_State *L);

/* Options are plain Lua tables. The string stays rooted by its table. */
const char *pg_net_string(lua_State *L, int index, const char *key);
int pg_net_number(lua_State *L, int index, const char *key, int limit);
void pg_net_set(lua_State *L, const char *key, int value);
bool pg_net_proxy(lua_State *L, int index, struct pg_proxy *proxy);
void pg_net_clear(void *data, size_t size);
int64_t pg_net_now(void);
__attribute__((visibility("hidden"))) bool pg_net_peer(int fd, int port, int64_t deadline);

#endif
