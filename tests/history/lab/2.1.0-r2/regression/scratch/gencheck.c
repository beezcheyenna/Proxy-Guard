#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
// Private kernel ABI regression, only run on a disposable, disconnected guest.
#include "pg.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
static void check(const char *s){assert(!system(s));}
static uint32_t sample_generation(void) {
    int fd=-1; uint32_t gen=pg_nft_generation(&fd);
    if (fd>=0) close(fd);
    return gen;
}
int main(void) {
    assert(!access("/etc/pgvm-fixture",F_OK)&&!access("/.proxy-guard-test-root",F_OK));
    struct pg_inventory before,now;
    assert(pg_inventory(&before,false)&&!before.main&&!before.update);
    check("nft -f /mnt/pg-test/qa.nft");
    assert(pg_inventory(&before,false)&&before.main);
    uint32_t gen=sample_generation();assert(gen);
    check("nft -f /mnt/pg-test/qa.nft");
    assert(pg_inventory(&now,false)&&now.main&&now.main!=before.main);
    assert(!pg_service_revoke_at(0)&&!pg_service_revoke_at(gen));
    check("nft list set inet proxy_guard service_ifaces | grep -q 'test1'");
    puts("PASS replaced table remains intact on stale and zero generation");
    gen=sample_generation();assert(gen);
    check("nft 'add element inet proxy_guard healthy_ifaces { test2 timeout 1m }'");
    assert(!pg_service_revoke_at(gen));
    check("nft list set inet proxy_guard service_ifaces | grep -q test1");
    puts("PASS stale generation rejected with unchanged table handle");
    gen=sample_generation();assert(gen && pg_service_revoke_at(gen));
    check("nft list set inet proxy_guard service_ifaces | grep -q 'type ifname'");
    check("! nft list set inet proxy_guard service_ifaces | grep -q test1");
    check("nft list set inet proxy_guard healthy_ifaces | grep -q test2");
    check("nft list set inet proxy_guard heartbeat_ifaces | grep -q test3");
    puts("PASS service-only withdrawal and heartbeat isolation on current generation");
    check("nft delete table inet proxy_guard");
    return 0;
}
