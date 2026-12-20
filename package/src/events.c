// SPDX-License-Identifier: MIT
// PassWall change notifications only. Do not construct or cache a ruleset
// here. The existing reconciler reads and verifies the affected objects.
#include "pg.h"
#include <errno.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct selection {
    const char *kind;
    unsigned table, object;
};

static bool select_event(unsigned type, struct selection *s)
{
    switch (type) {
    case NFT_MSG_NEWTABLE: case NFT_MSG_DELTABLE: case NFT_MSG_DESTROYTABLE:
        *s = (struct selection){"table", NFTA_TABLE_NAME, 0};
        break;
    case NFT_MSG_NEWCHAIN: case NFT_MSG_DELCHAIN: case NFT_MSG_DESTROYCHAIN:
        *s = (struct selection){"chain", NFTA_CHAIN_TABLE, NFTA_CHAIN_NAME};
        break;
    case NFT_MSG_NEWRULE: case NFT_MSG_DELRULE: case NFT_MSG_DESTROYRULE:
        *s = (struct selection){"rule", NFTA_RULE_TABLE, NFTA_RULE_CHAIN};
        break;
    case NFT_MSG_NEWSET: case NFT_MSG_DELSET: case NFT_MSG_DESTROYSET:
        *s = (struct selection){"set", NFTA_SET_TABLE, NFTA_SET_NAME};
        break;
    case NFT_MSG_NEWSETELEM: case NFT_MSG_DELSETELEM: case NFT_MSG_DESTROYSETELEM:
        *s = (struct selection){"element", NFTA_SET_ELEM_LIST_TABLE, NFTA_SET_ELEM_LIST_SET};
        break;
    default:
        return false;
    }
    return true;
}

// Normalize to the same change keys consumed by passwall-batch.lua. Adds,
// deletes and flushes all trigger a fresh check, never an inferred decision.
static int event_line(const struct nlmsghdr *h, const char *client, char *out, size_t cap)
{
    if (h->nlmsg_type == NLMSG_ERROR || h->nlmsg_type == NLMSG_OVERRUN ||
        (h->nlmsg_flags & NLM_F_DUMP_INTR)) return -1;
    if (NFNL_SUBSYS_ID(h->nlmsg_type) != NFNL_SUBSYS_NFTABLES) return 0;
    struct selection s;
    if (!select_event(NFNL_MSG_TYPE(h->nlmsg_type), &s)) return 0;
    if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nfgenmsg))) return -1;
    const struct nfgenmsg *gen = NLMSG_DATA(h);
    if (gen->nfgen_family != NFPROTO_INET && gen->nfgen_family != NFPROTO_UNSPEC) return 0;
    const unsigned char *p = (const unsigned char *)gen + NLMSG_ALIGN(sizeof(*gen));
    size_t left = NLMSG_PAYLOAD(h, sizeof(*gen));
    const char *table = NULL, *object = NULL;
    bool hook = false;
    while (left) {
        if (left < NLA_HDRLEN) return -1;
        const struct nlattr *a = (const void *)p;
        size_t step = NLA_ALIGN(a->nla_len);
        if (a->nla_len < NLA_HDRLEN || step > left) return -1;
        unsigned type = a->nla_type & NLA_TYPE_MASK;
        if (type == s.table || (s.object && type == s.object)) {
            const char *name = (const char *)p + NLA_HDRLEN;
            size_t n = a->nla_len - NLA_HDRLEN;
            if (n < 2 || n > NFT_NAME_MAXLEN || memchr(name, 0, n) != name + n - 1)
                return -1;
            const char **dest = type == s.table ? &table : &object;
            if (*dest) return -1;
            *dest = name;
        } else if (type == NFTA_CHAIN_HOOK && !strcmp(s.kind, "chain")) {
            hook = true;
        }
        p += step;
        left -= step;
    }
    if (table && strcmp(table, client) && strcmp(table, "proxy_guard_path")) return 0;

    // Never pass unchecked names to the line reader. A table-wide or
    // ambiguous change invalidates the scope instead of being discarded.
    if (object && object[strspn(object, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                        "abcdefghijklmnopqrstuvwxyz0123456789_")])
        object = NULL;
    // The shell checks the permanent scope sets, never the generated mirrors.
    // Do not enqueue thousands of our own element changes on the reader pipe.
    // Keep source sets (even with the same name) and ambiguous events intact.
    if (table && object && !strcmp(table, "proxy_guard_path") &&
        (!strcmp(s.kind, "element") || !strcmp(s.kind, "set")) &&
        !strncmp(object, "path_set_", 9) && object[9] &&
        !object[9 + strspn(object + 9, "0123456789")])
        return 0;
    int n;
    if (!table) n = snprintf(out, cap, "flush ruleset\n");
    else if (!object) n = snprintf(out, cap, "add table inet %s\n", table);
    else n = snprintf(out, cap, "add %s inet %s %s%s\n", s.kind, table, object,
                      hook ? " hook changed" : "");
    return n > 0 && (size_t)n < cap ? n : -1;
}

static bool consume(const void *data, size_t left, const char *client, int output)
{
    const unsigned char *p = data;
    char line[512];
    if (!left) return false;
    while (left) {
        if (left < NLMSG_HDRLEN) return false;
        const struct nlmsghdr *h = (const void *)p;
        if (h->nlmsg_len < NLMSG_HDRLEN || h->nlmsg_len > left) return false;
        size_t step = NLMSG_ALIGN(h->nlmsg_len);
        if (step > left) return false;
        int n = event_line(h, client, line, sizeof(line));
        if (n < 0) return false;
        if (n) {
            ssize_t written;
            do { written = write(output, line, (size_t)n); } while (written < 0 && errno == EINTR);
            if (written != n) return false;
        }
        p += step;
        left -= step;
    }
    return true;
}

// A lost notification ends this subscription. The owner withdraws its ready
// marker and requires a new baseline before accepting incremental updates.
int pg_watch_events(int fd, const char *client)
{
    const size_t cap = 256 * 1024;
    void *data = malloc(cap);
    if (!data) return 1;
    for (;;) {
        struct sockaddr_nl src = {0};
        struct iovec io = { .iov_base = data, .iov_len = cap };
        struct msghdr msg = { .msg_name = &src, .msg_namelen = sizeof(src),
                               .msg_iov = &io, .msg_iovlen = 1 };
        ssize_t n = recvmsg(fd, &msg, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
            msg.msg_namelen != sizeof(src) || src.nl_family != AF_NETLINK ||
            src.nl_pid != 0 || src.nl_groups != (1u << (NFNLGRP_NFTABLES - 1)) ||
            !consume(data, (size_t)n, client, STDOUT_FILENO)) break;
    }
    free(data);
    return 1;
}
