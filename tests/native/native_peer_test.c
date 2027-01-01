// SPDX-License-Identifier: MIT
// Linux-only parser tests. No credentials or network services are used.
#include <assert.h>
#include "../../package/src/net.c"
int main(void)
{
    const char *src="0100007F:0438", *dst="0100007F:5000";
    char row[180];
    unsigned owner=(unsigned)geteuid();
    for (unsigned i=0;i<2;i++) {
        unsigned uid=owner+i;
        snprintf(row,sizeof(row),"  0: %s %s 01 000:000 00:000 0 %u 0 91 0",src,dst,uid);
        assert(peer_row(row,src,dst)==(i?-1:1));
        assert(peer_row(row,dst,src)==0);
        assert(pg_root_socket(row)==(uid==0));
        snprintf(row,sizeof(row),"  0: %s %s 01 000:000 00:000 0 %u 0 0 0",src,dst,uid);
        assert(peer_row(row,src,dst)==0);
        snprintf(row,sizeof(row),"  0: %s %s 0A 000:000 00:000 0 %u 0 91 0",src,dst,uid);
        assert(peer_row(row,src,dst)==0);
    }
    assert(!pg_root_socket(" \t"));
    assert(peer_row("0: invalid",src,dst)==0);
    puts("PASS socket UID, reversed tuple, pending, listening and malformed rows");
}
