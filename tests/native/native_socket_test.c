// SPDX-License-Identifier: MIT
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "../../package/src/proc-socket.h"

static bool reference(const char *line, bool tcp, uint64_t filter,
                      char addr[33], unsigned *port, char inode[24])
{
    unsigned state;
    return sscanf(line, " %*u: %32[0-9A-Fa-f]:%x %*s %x %*s %*s %*s %*s %*s %23[0-9]",
                  addr, port, &state, inode) == 4 &&
           state == (tcp ? 0x0a : 0x07) && *port && *port <= 65535 &&
           (!filter || filter == *port);
}

static bool compare(const char *line, bool tcp, uint64_t filter)
{
    char a[33], b[33], i[24], j[24];
    unsigned p, q;
    bool old = reference(line, tcp, filter, a, &p, i);
    bool actual = pg_socket_row(line, tcp, filter, b, &q, j);
    assert(old == actual);
    if (actual) assert(p == q && !strcmp(a, b) && !strcmp(i, j));
    return actual;
}

static void check_invalid(const char *line)
{
    char a[33], i[24];
    unsigned p;
    assert(!pg_socket_row(line, true, 0, a, &p, i));
}

int main(void)
{
    const char *addr[] = {"00000000", "0100007F", "0200000A",
        "00000000000000000000000000000000",
        "0000000000000000FFFF00000100007F",
        "00000000000000000000000001000000"};
    char line[256];
    unsigned checked = 0, matched = 0;
    for (unsigned x = 0; x <= 65535; ++x) {
        const char *local = addr[(x / 16) % 6];
        const char *remote = addr[strlen(local) == 8 ? 0 : 3];
        unsigned state = (x + x / 16) % 16;
        int size = snprintf(line, sizeof(line),
            " %5u: %s:%04X %s:%04X %02X 00000000:00000001 00:00000000 00000000 %5u 0 %llu 1 abc 100 0\n",
            x * 21, local, x, remote, 65535 - x, state, x,
            (unsigned long long)x * 0x100000001ULL);
        assert(size > 0 && (size_t)size < sizeof(line));
        for (int tcp = 0; tcp <= 1; ++tcp) {
            matched += compare(line, tcp, 0);
            matched += compare(line, tcp, x);
            assert(!compare(line, tcp, x + 1));
            checked += 3;
        }
    }
    assert(matched == 16384);
    const char *row = "0: 0100007f:0001 00000000:0000 0a 0:0 0:0 0 0 0 18446744073709551615";
    assert(compare(row, true, 1));
    const char *id = strstr(row, "18446");
    for (size_t i = 0; i <= (size_t)(id - row); ++i) {
        char *cut = malloc(i + 1);
        assert(cut);
        memcpy(cut, row, i);
        cut[i] = 0;
        check_invalid(cut);
        free(cut);
    }
    check_invalid("1: 0100007F:0050 000\r00000:0000 0A 0 0 0 0 0 12345");
    check_invalid("sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode");
    check_invalid("1: 0100007F:0000 00000000:0000 0A 0 0 0 0 0 1");
    check_invalid("1: 0100007F:ffff 00000000:0000 0A 0 0 0 0 0 123456789012345678901234");
    check_invalid("1: 0100007F:ffff 00000000:0000 0A 0 0 0 0 0 1024bad");
    printf("PASS %u socket comparisons, %u matches, truncated and invalid rows\n", checked, matched);
    return 0;
}
