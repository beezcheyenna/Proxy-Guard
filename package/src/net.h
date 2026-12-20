/* SPDX-License-Identifier: MIT */
#ifndef PG_NET_H
#define PG_NET_H

#include <stdbool.h>
#include <stdint.h>
#include <lua.h>
#include <lauxlib.h>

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

#endif
