// SPDX-License-Identifier: MIT
// Linux host, -ffunction-sections -Wl,--gc-sections, Lua 5.1 headers.
// Use private request files and an owned, stopped child. Never run a
// real supervisor, access a router or start a firewall transaction.
#include <assert.h>
#include "../../package/src/pg.h"
#undef PG_RUN
#define PG_RUN "./"
#undef PG_LIB
#define PG_LIB "./"
#define main runtime_main
#include "../../package/src/runtime.c"
#undef main

static void exercise(bool reader)
{
    const char *file = reader ? "pw-watch-request" : "pw-full-request";
    const char *initial = "11111111-2222-3333-4444-555555555555\n";
    const char *current = "22222222-2222-3333-4444-555555555555\n";
    struct path_task task = {0};
    assert(pg_write(file, initial, strlen(initial)));
    assert(requested_epoch(reader, task.epoch));
    task.pid = fork();
    assert(task.pid >= 0);
    if (!task.pid) {
        assert(!prctl(PR_SET_PDEATHSIG, SIGKILL));
        assert(!setpgid(0, 0));
        raise(SIGSTOP);
        _exit(1);
    }
    int status;
    assert(waitpid(task.pid, &status, WUNTRACED) == task.pid && WIFSTOPPED(status));
    // The same epoch, a partial marker, or a withdrawn request cannot
    // start retirement. A transient change must reset the grace period.
    char text[160];
    snprintf(text, sizeof(text), "%s%s", initial, reader ? "passwall2\n" : "dual\ninitial\n");
    assert(pg_write(file, text, strlen(text)));
    maintain(&task, reader);
    assert(!task.obsolete && !task.terminating);
    assert(pg_write(file, "partial\n", 8));
    maintain(&task, reader);
    assert(!task.obsolete);
    assert(pg_write(file, current, strlen(current)));
    maintain(&task, reader);
    assert(task.obsolete && !task.terminating);
    assert(!unlink(file));
    maintain(&task, reader);
    assert(!task.obsolete && !task.terminating);
    assert(pg_write(file, current, strlen(current)));
    maintain(&task, reader);
    task.obsolete -= 2001;
    maintain(&task, reader);
    assert(task.terminating);
    task.obsolete -= 1001;
    maintain(&task, reader);
    assert(waitpid(task.pid, &status, 0) == task.pid && WIFSIGNALED(status));
    assert(WTERMSIG(status) == SIGKILL);
    assert(!unlink(file));
    maintain(&task, reader);
    assert(!task.pid && !task.terminating && !task.obsolete);
}

int main(void)
{
    char dir[] = "/tmp/pg-supervision-XXXXXX";
    assert(mkdtemp(dir) && !chdir(dir));
    exercise(true);
    exercise(false);
    assert(!chdir("/") && !rmdir(dir));
    puts("PASS independent reader and verifier retirement, request withdrawal and epoch checks");
}
