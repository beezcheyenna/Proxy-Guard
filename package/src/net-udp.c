/* SPDX-License-Identifier: MIT */
#include "net.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MS INT64_C(1000000)
#define ENVELOPE 10
#define DNS_HEADER 12
#define MAX_QUESTION (255+4)
#define MAX_REPLY 4096

struct relay {
    int control, udp;
};

struct probe {
    struct pg_proxy proxy;
    struct relay relay[2];
    int64_t deadline;
    const char *stage;
    int associations, attempts, timeouts[2], timeout_count;
    bool timed_out, first_only, retry_replied;
};

static uint16_t get16(const unsigned char *s)
{
    return (uint16_t)((s[0] << 8) | s[1]);
}

static unsigned char lower(unsigned char c)
{
    return c >= 'A' && c <= 'Z' ? c + ('a'-'A') : c;
}

/* Build the bounded A/IN question once for both attempts and verification. */
static size_t question(const char *name, unsigned char *out)
{
    if (!name || !*name || strlen(name) > 253)
        return 0;
    size_t pos = 0;
    for (;;) {
        size_t len = strcspn(name, ".");
        if (!len || len > 63 || name[0] == '-' || name[len-1] == '-')
            return 0;
        out[pos++] = (unsigned char)len;
        for (size_t i = 0; i < len; i++) {
            unsigned char c = lower(name[i]);
            if (c != '-' && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9'))
                return 0;
            out[pos++] = c;
        }
        if (!name[len])
            break;
        name += len+1;
    }
    memcpy(out+pos, "\0\0\1\0\1", 5);
    return pos+5;
}

static bool valid_dns(const unsigned char *dns, size_t size, const unsigned char *id,
                      const unsigned char *q, size_t qlen)
{
    if (size < DNS_HEADER || size > MAX_REPLY || memcmp(dns, id, 2) ||
        (dns[2] & 0xfa) != 0x80 || (dns[3] & 0x0f) || get16(dns+4) != 1)
        return false;
    /* Compare each label independently. Limit pointer chains, including
       cycles, and read QTYPE/QCLASS after the first pointer on the wire. */
    size_t pos = DNS_HEADER, end = 0, match = 0;
    for (int step = 0; step < 128 && pos < size; step++) {
        size_t len = dns[pos++];
        if (len >= 192) {
            if (pos == size)
                return false;
            if (!end)
                end = pos+1;
            pos = ((len & 63) << 8) | dns[pos];
            continue;
        }
        if (len > 63 || match >= qlen || len != q[match++])
            return false;
        if (!len) {
            if (!end)
                end = pos;
            return match+4 == qlen && end+4 <= size && !memcmp(dns+end, q+match, 4);
        }
        if (pos+len > size || match+len >= qlen)
            return false;
        for (size_t i = 0; i < len; i++)
            if (lower(dns[pos++]) != q[match++])
                return false;
    }
    return false;
}

int pg_net_valid_dns(lua_State *L)
{
    unsigned char q[MAX_QUESTION];
    bool valid = false;
    if (lua_type(L, 1) == LUA_TSTRING && lua_type(L, 2) == LUA_TSTRING &&
        lua_objlen(L, 2) == 2 && lua_type(L, 3) == LUA_TSTRING) {
        const char *name = lua_tostring(L, 3);
        size_t n = lua_objlen(L, 3) == strlen(name) ? question(name, q) : 0;
        valid = n && valid_dns((const unsigned char *)lua_tostring(L, 1), lua_objlen(L, 1),
                               (const unsigned char *)lua_tostring(L, 2), q, n);
    }
    lua_pushboolean(L, valid);
    return 1;
}

/* All operations use one absolute deadline, including interrupted calls and
   the second TCP handshake. A retry cutoff is not a transport failure. */
static int wait_until(struct probe *p, struct pollfd *fds, int count, int64_t until)
{
    for (;;) {
        int64_t now = pg_net_now();
        if (now < 0)
            return -1;
        if (now >= p->deadline) {
            p->timed_out = true;
            return -1;
        }
        if (now >= until)
            return 0;
        int ms = (int)((until - now + MS-1) / MS);
        int rc = poll(fds, count, ms);
        if (rc < 0 && errno == EINTR)
            continue;
        if (rc < 0)
            return -1;
        if (!rc && p->timeout_count < 2)
            p->timeouts[p->timeout_count++] = ms;
        now = pg_net_now();
        if (now < 0)
            return -1;
        if (now >= p->deadline || (!rc && until == p->deadline)) {
            p->timed_out = true;
            return -1;
        }
        return rc;
    }
}

static bool ready(struct probe *p, int fd, short events)
{
    /* The retry handshake and the first UDP reply run concurrently. */
    bool retry = p->attempts == 1;
    struct pollfd fds[] = {
        {.fd = fd, .events = events},
        {.fd = p->relay[0].udp, .events = POLLIN}
    };
    if (wait_until(p, fds, retry ? 2 : 1, p->deadline) <= 0)
        return false;
    if (retry && (fds[1].revents & POLLIN)) {
        /* Drain a ready control reply before considering the old datagram.
           A queued refusal or truncated frame must win. Never wait here
           for an idle retry when the first relay has already answered. */
        if (events == POLLIN && (fds[0].revents & (POLLIN | POLLHUP | POLLERR)))
            return true;
        p->first_only = true;
        return false;
    }
    return (fds[0].revents & events) != 0;
}

static bool connect_local(struct probe *p, int *fd, int family, int type,
                          const struct sockaddr *addr, socklen_t len)
{
    *fd = socket(family, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (*fd < 0)
        return false;
    if (!connect(*fd, addr, len))
        return true;
    if (errno != EINPROGRESS || !ready(p, *fd, POLLOUT))
        return false;
    int error = 0;
    socklen_t n = sizeof(error);
    return !getsockopt(*fd, SOL_SOCKET, SO_ERROR, &error, &n) && !error;
}

static bool write_all(struct probe *p, int fd, const unsigned char *data, size_t len)
{
    while (len) {
        if (!ready(p, fd, POLLOUT))
            return false;
        ssize_t n = send(fd, data, len, MSG_NOSIGNAL);
        if (n < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        if (n <= 0)
            return false;
        data += n;
        len -= n;
    }
    return true;
}

static bool read_all(struct probe *p, int fd, unsigned char *data, size_t len)
{
    while (len) {
        if (!ready(p, fd, POLLIN))
            return false;
        ssize_t n = recv(fd, data, len, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        /* EOF before any retry response leaves the original probe pending.
           A refusal or a truncated control frame is still a failure. */
        if (p->attempts == 1) {
            if (n == 0 && !p->retry_replied)
                p->first_only = true;
            if (n > 0)
                p->retry_replied = true;
        }
        if (n <= 0)
            return false;
        data += n;
        len -= n;
    }
    return true;
}

static bool authenticate(struct probe *p, int fd)
{
    p->stage = "socks_method";
    const unsigned char basic[] = {5, 2, 0, 2}, none[] = {5, 1, 0};
    unsigned char reply[2];
    bool auth = p->proxy.username[0] != 0;
    if (!write_all(p, fd, auth ? basic : none, auth ? sizeof(basic) : sizeof(none)) ||
        !read_all(p, fd, reply, 2) || reply[0] != 5)
        return false;
    if (reply[1] == 0)
        return true;
    if (reply[1] != 2 || !auth)
        return false;

    p->stage = "socks_authentication";
    size_t u = strlen(p->proxy.username), v = strlen(p->proxy.password);
    unsigned char frame[3+255+255] = {1, (unsigned char)u};
    memcpy(frame+2, p->proxy.username, u);
    frame[u+2] = (unsigned char)v;
    memcpy(frame+u+3, p->proxy.password, v);
    bool sent = write_all(p, fd, frame, 3+u+v);
    pg_net_clear(frame, sizeof(frame));
    return sent && read_all(p, fd, reply, 2) && reply[0] == 1 && reply[1] == 0;
}

static bool associate(struct probe *p, struct relay *relay)
{
    p->stage = "socks_connect";
    p->associations++;
    struct sockaddr_in addr = {
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(p->proxy.port)
    };
    if (!connect_local(p, &relay->control, AF_INET, SOCK_STREAM,
                       (const struct sockaddr *)&addr, sizeof(addr)))
        return false;
    int fd = relay->control;
    if (p->proxy.username[0] && !pg_net_peer(fd,p->proxy.port,p->deadline))
        return false;
    if (!authenticate(p, fd))
        return false;

    p->stage = "socks_associate";
    const unsigned char request[10] = {5, 3, 0, 1};
    unsigned char reply[4];
    if (!write_all(p, fd, request, sizeof(request)) || !read_all(p, fd, reply, 4) ||
        memcmp(reply, "\5\0\0", 3))
        return false;
    /* Never resolve or contact a relay outside the local machine. */
    if (reply[3] == 1) {
        unsigned char bind[6];
        if (!read_all(p, fd, bind, sizeof(bind)) || !get16(bind+4))
            return false;
        if (bind[0] == 127)
            memcpy(&addr.sin_addr, bind, 4);
        else if (memcmp(bind, "\0\0\0\0", 4))
            return false;
        memcpy(&addr.sin_port, bind+4, 2);
        return connect_local(p, &relay->udp, AF_INET, SOCK_DGRAM,
                             (const struct sockaddr *)&addr, sizeof(addr));
    }
    if (reply[3] == 4) {
        unsigned char bind[18];
        struct sockaddr_in6 v6 = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
        if (!read_all(p, fd, bind, sizeof(bind)) || !get16(bind+16) ||
            (memcmp(bind, &in6addr_any, 16) && memcmp(bind, &in6addr_loopback, 16)))
            return false;
        memcpy(&v6.sin6_port, bind+16, 2);
        return connect_local(p, &relay->udp, AF_INET6, SOCK_DGRAM,
                             (const struct sockaddr *)&v6, sizeof(v6));
    }
    return false;
}

static bool transmit(struct probe *p, int fd, const unsigned char *packet, size_t size)
{
    p->stage = "udp_send";
    for (;;) {
        if (!ready(p, fd, POLLOUT))
            return false;
        ssize_t n = send(fd, packet, size, MSG_NOSIGNAL);
        if (n < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        if (n != (ssize_t)size)
            return false;
        p->attempts++;
        p->stage = "udp_reply";
        return true;
    }
}

static bool exchange(struct probe *p, unsigned char *packet, size_t qlen)
{
    struct relay *a = &p->relay[0], *b = &p->relay[1];
    if (!associate(p, a))
        return false;
    int random = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (random < 0)
        return false;
    ssize_t n = read(random, packet+ENVELOPE, 2);
    close(random);
    size_t size = ENVELOPE+DNS_HEADER+qlen;
    if (n != 2 || !transmit(p, a->udp, packet, size))
        return false;
    int64_t sent = pg_net_now();
    if (sent < 0)
        return false;
    int64_t left = p->deadline-sent;
    int64_t cutoff = left >= 200*MS ? sent+left/2 : p->deadline;
    struct pollfd fds[2] = {{.fd = a->udp, .events = POLLIN}, {.fd = -1, .events = POLLIN}};
    int rc = wait_until(p, fds, 1, cutoff);
    if (rc < 0)
        return false;
    if (!rc) {
        /* Retry silence only, with a new association but the original DNS
           ID. Retain both control sockets and accept a delayed first reply. */
        if (associate(p, b) && transmit(p, b->udp, packet, size))
            fds[1].fd = b->udp;
        else if (!p->first_only)
            return false;
        p->stage = "udp_reply";
        if (wait_until(p, fds, 2, p->deadline) <= 0)
            return false;
    }
    int which = fds[0].revents ? 0 : 1;
    if (!(fds[which].revents & POLLIN))
        return false;
    unsigned char reply[MAX_REPLY];
    n = recv(fds[which].fd, reply, sizeof(reply), MSG_TRUNC);
    if (n < ENVELOPE + DNS_HEADER || n > MAX_REPLY)
        return false;
    p->stage = "udp_envelope";
    if (memcmp(packet, reply, ENVELOPE))
        return false;
    p->stage = "dns_response";
    return valid_dns(reply+ENVELOPE, n-ENVELOPE, packet+ENVELOPE,
                     packet+ENVELOPE+DNS_HEADER, qlen);
}

int pg_net_udp(lua_State *L)
{
    int64_t began = pg_net_now();
    luaL_checktype(L, 1, LUA_TTABLE);
    struct probe p = {.relay = {{-1, -1}, {-1, -1}}, .stage = "socket"};
    int timeout = pg_net_number(L, 1, "udp_timeout", 10);
    p.deadline = began + timeout * INT64_C(1000000000);
    unsigned char packet[ENVELOPE+DNS_HEADER+MAX_QUESTION] = {0, 0, 0, 1};
    int port = pg_net_number(L, 1, "udp_port", 65535);
    packet[8] = (unsigned char)(port >> 8);
    packet[9] = (unsigned char)port;
    packet[ENVELOPE+2] = 1;
    packet[ENVELOPE+5] = 1;
    size_t qlen = question(pg_net_string(L, 1, "udp_query"), packet+ENVELOPE+DNS_HEADER);
    const char *server = pg_net_string(L, 1, "udp_server");
    bool ok = began >= 0 && timeout && port && qlen && server &&
              inet_pton(AF_INET, server, packet+4) == 1;
    if (ok) {
        p.stage = "socks_method";
        ok = pg_net_proxy(L, 1, &p.proxy) && exchange(&p, packet, qlen);
    }
    pg_net_clear(&p.proxy, sizeof(p.proxy));
    for (int i = 0; i < 2; i++) {
        if (p.relay[i].udp >= 0)
            close(p.relay[i].udp);
        if (p.relay[i].control >= 0)
            close(p.relay[i].control);
    }
    int64_t ended = pg_net_now();
    if (ended < began || ended >= p.deadline) {
        p.timed_out = true;
        ok = false;
    }
    lua_createtable(L, 0, 6);
    lua_pushboolean(L, 1);
    lua_setfield(L, -2, "enabled");
    lua_pushboolean(L, ok);
    lua_setfield(L, -2, "ok");
    lua_pushstring(L, ok ? "passed" : p.stage);
    lua_setfield(L, -2, "code");
    if (p.timed_out) {
        lua_pushboolean(L, 1);
        lua_setfield(L, -2, "timed_out");
    }
    pg_net_set(L, "attempts", p.attempts);
    pg_net_set(L, "milliseconds", began >= 0 && ended >= began ? (int)((ended-began)/MS) : 0);

    /* Keep low-level retry measurements separate from the public status. */
    lua_createtable(L, 0, 2);
    pg_net_set(L, "associations", p.associations);
    lua_createtable(L, p.timeout_count, 0);
    for (int i = 0; i < p.timeout_count; i++) {
        lua_pushinteger(L, p.timeouts[i]);
        lua_rawseti(L, -2, i+1);
    }
    lua_setfield(L, -2, "timeouts");
    return 2;
}
