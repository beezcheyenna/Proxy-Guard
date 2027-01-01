#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>
#include <stdio.h>
int main(void) {
    lua_State *L=luaL_newstate();
    luaL_openlibs(L);
    int rc=luaL_loadfile(L,NULL) || lua_pcall(L,0,0,0);
    if (rc) fprintf(stderr,"%s\n", lua_tostring(L,-1));
    lua_close(L);
    return rc;
}
