// SPDX-License-Identifier: MIT
// Encode the worker's complete typed policy string. Never replace the
// comparison with a digest, unordered traversal or a cached permit.
#include <lua.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

struct output {
    char *data;
    size_t used, capacity;
};

struct field {
    const char *name;
    size_t len;
    int value;
    bool numeric;
};

static bool append(lua_State *L, struct output *out, const char *p, size_t n)
{
    if (n > 2097152 - out->used) return false;
    if (out->used + n > out->capacity) {
        size_t cap = out->capacity;
        do { cap *= 2; } while (cap < out->used + n);
        // Lua owns all expanded buffers, including on allocation failures.
        char *data = lua_newuserdata(L, cap);
        memcpy(data, out->data, out->used);
        lua_replace(L, 3);
        out->data = data;
        out->capacity = cap;
    }
    memcpy(out->data + out->used, p, n);
    out->used += n;
    return true;
}

#define LIT(s) append(L, out, (s), sizeof(s)-1)

static int compare(const void *a, const void *b)
{
    return strcoll(((const struct field *)a)->name,
                   ((const struct field *)b)->name);
}

static bool encode(lua_State *L, struct output *out, int index, unsigned depth)
{
    if (depth > 48 || !lua_checkstack(L, 8)) return false;
    int kind = lua_type(L, index);
    if (kind == LUA_TNIL) return LIT("nil:nil");
    if (kind == LUA_TBOOLEAN)
        return lua_toboolean(L, index) ? LIT("boolean:true") : LIT("boolean:false");
    if (kind == LUA_TSTRING || kind == LUA_TNUMBER) {
        size_t n;
        const char *s = lua_tolstring(L, index, &n);
        return (kind == LUA_TSTRING ? LIT("string:") : LIT("number:")) &&
               append(L, out, s, n);
    }
    if (kind != LUA_TTABLE || lua_getmetatable(L, index)) return false;

    int base = lua_gettop(L);
    size_t count = 0;
    bool filtered = !depth && lua_istable(L, 2);
    lua_pushnil(L);
    while (lua_next(L, index)) {
        if (filtered) {
            lua_pushvalue(L, -2);
            lua_rawget(L, 2);
            bool skip = lua_toboolean(L, -1);
            lua_pop(L, 1);
            if (skip) { lua_pop(L, 1); continue; }
        }
        if (++count > 3000 || !lua_checkstack(L, 8)) return false;
        // Retain both key and value on the Lua stack. Only the duplicate
        // goes to lua_next, so converting numeric keys cannot change iteration.
        lua_pushvalue(L, -2);
    }
    struct field local[8];
    struct field *keys = count <= 8 ? local : lua_newuserdata(L, count * sizeof(*keys));
    for (size_t n = 0; n < count; ++n) {
        int k = base + (int)(2*n) + 1;
        int type = lua_type(L, k);
        if (type != LUA_TSTRING && type != LUA_TNUMBER) return false;
        keys[n].value = k + 1;
        keys[n].numeric = type == LUA_TNUMBER;
        keys[n].name = lua_tolstring(L, k, &keys[n].len);
        if (memchr(keys[n].name, 0, keys[n].len)) return false;
    }
    if (count > 1) qsort(keys, count, sizeof(*keys), compare);
    if (!LIT("{")) return false;
    for (size_t i = 0; i < count; ++i) {
        // Ambiguous key order must use the original Lua implementation.
        if (i && (!compare(&keys[i-1], &keys[i]) || !LIT(";"))) return false;
        if (!(keys[i].numeric ? LIT("number:") : LIT("string:")) ||
            !append(L, out, keys[i].name, keys[i].len) || !LIT("=") ||
            !encode(L, out, keys[i].value, depth + 1)) return false;
    }
    lua_settop(L, base);
    return LIT("}");
}

int pg_signature(lua_State *L)
{
    lua_settop(L, 2);
    if (!lua_isnil(L, 2) && (!lua_istable(L, 2) || lua_getmetatable(L, 2)))
        return 0;
    // Set elements and most small inputs fit here. Reserve index 3 for
    // the Lua-owned buffer only if the output grows beyond this frame.
    char small[512];
    struct output buf = { .data = small, .capacity = sizeof(small) };
    lua_pushnil(L);
    if (!encode(L, &buf, 1, 0)) return 0;
    lua_pushlstring(L, buf.data, buf.used);
    return 1;
}
