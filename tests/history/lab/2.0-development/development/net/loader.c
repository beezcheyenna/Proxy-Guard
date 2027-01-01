#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#include "net.h"
int luaopen_proxy_guard_native(lua_State *L) { lua_newtable(L); int n=lua_gettop(L); pg_net_register(L); if (n!=lua_gettop(L)) return luaL_error(L, "stack mismatch"); return 1; }
