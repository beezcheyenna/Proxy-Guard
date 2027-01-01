// SPDX-License-Identifier: MIT
#ifndef PROXY_GUARD_PROC_SOCKET_H
#define PROXY_GUARD_PROC_SOCKET_H
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static inline bool pg_column_space(char c)
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}

static inline const char *pg_next_column(const char *s)
{
    while (*s && !pg_column_space(*s)) ++s;
    while (pg_column_space(*s)) ++s;
    return s;
}

// UID is column eight in /proc/net/{tcp,udp}{,6}. The kernel records
// the socket owner separately from the daemon's current credentials.
static inline bool pg_root_socket(const char *line)
{
    while (pg_column_space(*line)) ++line;
    for (int i=0; i<7; ++i) line=pg_next_column(line);
    return line[0]=='0' && pg_column_space(line[1]);
}

static inline unsigned pg_hex_digit(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return 16;
}

// /proc/net/{tcp,udp}{,6}. Most TCP rows on a busy proxy are connections.
// Reject them by state before converting any address or inode.
static inline bool pg_socket_row(const char *line, bool tcp, uint64_t filter,
                          char addr[33], unsigned *port, char inode[24])
{
    while (pg_column_space(*line)) ++line;
    const char *local = pg_next_column(line);
    const char *state = pg_next_column(pg_next_column(local));
    if (state[0] != '0' || pg_hex_digit(state[1]) != (tcp ? 10u : 7u) ||
        !pg_column_space(state[2])) return false;

    const char *slot = line;
    while (*line >= '0' && *line <= '9') ++line;
    if (slot == line || *line != ':' || !pg_column_space(line[1])) return false;
    const char *p = local;
    while (pg_hex_digit(*p) < 16) ++p;
    size_t len = p - local;
    if ((len != 8 && len != 32) || *p != ':') return false;
    unsigned value = 0;
    for (int i = 0; i < 4; ++i) {
        unsigned digit = pg_hex_digit(*++p);
        if (digit >= 16) return false;
        value = value * 16 + digit;
    }
    if (!pg_column_space(p[1]) || !value || (filter && filter != value)) return false;

    // Skip queues, timer, retransmits, UID and timeout.
    p = pg_next_column(state);
    for (int i = 0; i < 5; ++i) p = pg_next_column(p);
    const char *id = p;
    while (*p >= '0' && *p <= '9') ++p;
    size_t n = p - id;
    if (!n || n > 23 || (*p && !pg_column_space(*p))) return false;
    memcpy(inode, id, n);
    inode[n] = 0;
    memcpy(addr, local, len);
    addr[len] = 0;
    *port = value;
    return true;
}
#endif
