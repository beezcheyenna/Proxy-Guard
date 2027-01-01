// SPDX-License-Identifier: MIT
// Build with -D_GNU_SOURCE -ffunction-sections -Wl,--gc-sections and Lua headers.
#ifndef PG_VERSION
#define PG_VERSION "test"
#endif
#define main proxy_guard_main
#include "../../package/src/runtime.c"
#undef main
#include <assert.h>

int main(void)
{
    char root[] = "./watch-XXXXXX";
    assert(mkdtemp(root) && chdir(root) == 0);
    int cfg = -1;
    assert(!mkdir("config",0700));
    assert(directory_watches("config","runtime",&cfg) < 0);
    assert(!mkdir("runtime",0700));
    for (int i = 0; i < 32; ++i) {
        int fd = directory_watches("config","runtime",&cfg);
        assert(fd >= 0);
        bool watch = true;
        int file = open("config/proxy_guard",O_CREAT | O_WRONLY,0600);
        assert(file >= 0 && !close(file));
        assert(notifications(fd,cfg,MAIN,&watch) && watch);
        assert(!unlink("config/proxy_guard"));
        const char *dir = i % 2 ? "runtime" : "config";
        assert(!rmdir(dir) && !mkdir(dir,0700));
        assert(notifications(fd,cfg,MAIN,&watch) && !watch);
        close(fd);
    }
    assert(!rmdir("runtime") && !rmdir("config") && !chdir("..") && !rmdir(root));
    puts("PASS initial missing directory, invalidation and 32 directory replacements");
    return 0;
}
