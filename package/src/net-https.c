/* SPDX-License-Identifier: MIT */
#include "net.h"
#include <arpa/inet.h>
#include <curl/curl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#define BODY_LIMIT 4096
#define HEADER_LIMIT 32768
#define MAX_BATCH 2

struct transfer {
    const char *url;
    CURL *easy;
    CURLcode rc;
    bool added, complete, oversized;
    long status;
    int total_ms, connect_ms, tls_ms, first_ms;
    int64_t started;
    size_t body_size, header_size;
    char body[BODY_LIMIT];
    char *headers;
};

/* Even a libcurl build missing proxy support must not open an origin socket. */
static curl_socket_t local_socket(void *data, curlsocktype purpose, struct curl_sockaddr *addr)
{
    const struct pg_proxy *proxy = data;
    struct sockaddr_in in;
    if (purpose != CURLSOCKTYPE_IPCXN || addr->family != AF_INET ||
        (addr->socktype & ~(SOCK_CLOEXEC | SOCK_NONBLOCK)) != SOCK_STREAM ||
        (addr->protocol != 0 && addr->protocol != IPPROTO_TCP) || addr->addrlen < sizeof(in))
        return CURL_SOCKET_BAD;
    memcpy(&in, &addr->addr, sizeof(in));
    if (in.sin_family != AF_INET || in.sin_addr.s_addr != htonl(INADDR_LOOPBACK) || ntohs(in.sin_port) != proxy->port)
        return CURL_SOCKET_BAD;
    /* libcurl may request creation flags along with the socket type. */
    return socket(AF_INET, addr->socktype | SOCK_CLOEXEC, addr->protocol);
}

static bool valid_url(const char *url, size_t length)
{
    if (!url || length > 512 || length != strlen(url) || strncmp(url, "https://", 8))
        return false;
    for (size_t i = 8; i < length; i++)
        if ((unsigned char)url[i] <= 32 || url[i] == 127)
            return false;

    const char *host = url + 8;
    size_t n = strcspn(host, "/?#");
    if (!n || n > 253 || !memchr(host, '.', n))
        return false;
    char name[254];
    memcpy(name, host, n);
    name[n] = 0;
    struct in_addr ip;
    if (inet_aton(name, &ip))
        return false;
    for (const char *part = name; ; ) {
        size_t len = strspn(part, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-");
        if (!len || len > 63 || *part == '-' || part[len-1] == '-')
            return false;
        if (!part[len])
            return true;
        if (part[len] != '.')
            return false;
        part += len+1;
    }
}

static size_t collect_body(char *bytes, size_t size, size_t count, void *data)
{
    struct transfer *t = data;
    if (!size || count > (BODY_LIMIT - t->body_size) / size) {
        t->oversized = true;
        return 0;
    }
    size_t n = size * count;
    memcpy(t->body + t->body_size, bytes, n);
    t->body_size += n;
    return n;
}

static size_t collect_header(char *bytes, size_t size, size_t count, void *data)
{
    struct transfer *t = data;
    if (!size || count > (HEADER_LIMIT - t->header_size) / size) {
        t->oversized = true;
        t->headers = NULL; /* Never authenticate or expose a truncated header block. */
        return 0;
    }
    size_t n = size * count;
    if (t->headers)
        memcpy(t->headers + t->header_size, bytes, n);
    t->header_size += n;
    return n;
}

static CURLcode configure(struct transfer *t, struct pg_proxy *proxy,
                          struct curl_slist *headers, bool official, long timeout_ms)
{
    CURL *easy = t->easy = curl_easy_init();
    if (!easy)
        return CURLE_FAILED_INIT;
    char address[48];
    snprintf(address, sizeof(address), "socks5h://127.0.0.1:%d", proxy->port);
    const char *ca = getenv("CURL_CA_BUNDLE");
    if (!ca || *ca != '/')
        ca = "/etc/ssl/certs/ca-certificates.crt";

    /* Check all options, especially on size-reduced libcurl builds. */
#define SET(key, value) do { \
    CURLcode status = curl_easy_setopt(easy, CURLOPT_##key, value); \
    if (status != CURLE_OK) return status; \
} while (0)
    SET(URL, t->url);
    SET(USERAGENT, "curl/" LIBCURL_VERSION);
    SET(PROXY, address);
    SET(PROXYTYPE, (long)CURLPROXY_SOCKS5_HOSTNAME);
    SET(NOPROXY, "");
    SET(OPENSOCKETFUNCTION, local_socket);
    SET(OPENSOCKETDATA, proxy);
    /* Never negotiate ambient GSSAPI credentials with the listener. */
    SET(SOCKS5_AUTH, (long)CURLAUTH_BASIC);
    if (proxy->username[0]) {
        SET(PROXYUSERNAME, proxy->username);
        SET(PROXYPASSWORD, proxy->password);
    }
#if LIBCURL_VERSION_NUM >= 0x075500
    SET(PROTOCOLS_STR, "https");
#else
    SET(PROTOCOLS, (long)CURLPROTO_HTTPS);
#endif
    SET(FOLLOWLOCATION, 0L);
    SET(SSL_VERIFYPEER, 1L);
    SET(SSL_VERIFYHOST, 2L);
    if (official) {
        /* Require a fresh hybrid key exchange for every PGHB request. */
        SET(SSLVERSION, (long)CURL_SSLVERSION_TLSv1_3 |
                        (long)CURL_SSLVERSION_MAX_TLSv1_3);
        SET(SSL_EC_CURVES, "X25519MLKEM768");
        SET(SSL_SESSIONID_CACHE, 0L);
    } else {
        SET(SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2);
    }
    SET(CAINFO, ca);
    if (headers)
        SET(HTTPHEADER, headers);
    SET(NOSIGNAL, 1L);
    SET(CONNECTTIMEOUT_MS, timeout_ms);
    SET(TIMEOUT_MS, timeout_ms);
    SET(FRESH_CONNECT, 1L);
    SET(FORBID_REUSE, 1L);
    SET(MAXFILESIZE_LARGE, (curl_off_t)BODY_LIMIT);
    SET(WRITEFUNCTION, collect_body);
    SET(WRITEDATA, t);
    SET(HEADERFUNCTION, collect_header);
    SET(HEADERDATA, t);
#undef SET
    return CURLE_OK;
}

static int timing(CURL *easy, CURLINFO info)
{
    curl_off_t us = 0;
    if (curl_easy_getinfo(easy, info, &us) != CURLE_OK || us < 0)
        return 0;
    return (int)((us + 500) / 1000);
}

static int remaining_ms(int64_t deadline)
{
    int64_t now = pg_net_now();
    if (now < 0 || now >= deadline)
        return 0;
    return (int)((deadline - now + 999999) / 1000000);
}

static CURLcode perform(CURLM *multi, struct transfer *req, int n, int64_t deadline)
{
    int running = 0;
    for (;;) {
        if (!remaining_ms(deadline))
            return CURLE_OPERATION_TIMEDOUT;
        if (curl_multi_perform(multi, &running) != CURLM_OK)
            return CURLE_FAILED_INIT;
        int left;
        CURLMsg *msg;
        while ((msg = curl_multi_info_read(multi, &left)) != NULL) {
            if (msg->msg != CURLMSG_DONE)
                continue;
            for (int i = 0; i < n; i++) {
                if (req[i].easy == msg->easy_handle) {
                    req[i].rc = msg->data.result;
                    req[i].complete = true;
                }
            }
        }
        if (!running)
            return CURLE_OK;
        int wait = remaining_ms(deadline);
        if (!wait)
            return CURLE_OPERATION_TIMEDOUT;
        if (curl_multi_poll(multi, NULL, 0, wait, NULL) != CURLM_OK)
            return CURLE_FAILED_INIT;
    }
}

static void run_batch(struct transfer *req, int n, struct pg_proxy *proxy,
                      int64_t deadline, bool official, const char *nonce)
{
    CURLM *multi = curl_multi_init();
    if (!multi)
        return;
    struct curl_slist *headers = NULL;
    if (official) {
        headers = curl_slist_append(NULL, "Cache-Control: no-cache");
        if (!headers)
            goto done;
        if (nonce) {
            char header[160];
            snprintf(header, sizeof(header), "X-PGHB-Nonce: %s", nonce);
            struct curl_slist *more = curl_slist_append(headers, header);
            if (!more)
                goto done;
            headers = more;
        }
    }
    if (curl_multi_setopt(multi, CURLMOPT_PIPELINING, 0L) != CURLM_OK)
        goto done;
    for (int i = 0; i < n; i++) {
        struct transfer *t = &req[i];
        if (t->rc == CURLE_URL_MALFORMAT)
            continue;
        int timeout = remaining_ms(deadline);
        t->rc = timeout ? configure(t, proxy, headers, official, timeout) : CURLE_OPERATION_TIMEDOUT;
        if (t->rc == CURLE_OK) {
            t->started = pg_net_now();
            t->added = t->started >= 0 && curl_multi_add_handle(multi, t->easy) == CURLM_OK;
            t->rc = CURLE_FAILED_INIT; /* Must see DONE to qualify even one success. */
        }
    }
    CURLcode result = perform(multi, req, n, deadline);
    for (int i = 0; i < n; i++) {
        struct transfer *t = &req[i];
        if (t->added) {
            if (!t->complete && result != CURLE_OK)
                t->rc = result;
            if (t->oversized)
                t->rc = CURLE_FILESIZE_EXCEEDED;
            curl_easy_getinfo(t->easy, CURLINFO_RESPONSE_CODE, &t->status);
            t->total_ms = timing(t->easy, CURLINFO_TOTAL_TIME_T);
            /* Our outer deadline can fire before libcurl updates TOTAL_TIME.
               In that case it still describes the last socket activity. */
            if (!t->complete && t->rc == CURLE_OPERATION_TIMEDOUT) {
                int64_t elapsed = pg_net_now() - t->started;
                if (elapsed > 0)
                    t->total_ms = (int)((elapsed + 500000) / 1000000);
            }
            t->connect_ms = timing(t->easy, CURLINFO_CONNECT_TIME_T);
            t->tls_ms = timing(t->easy, CURLINFO_APPCONNECT_TIME_T);
            t->first_ms = timing(t->easy, CURLINFO_STARTTRANSFER_TIME_T);
            curl_multi_remove_handle(multi, t->easy);
        }
        if (t->easy)
            curl_easy_cleanup(t->easy);
    }
done:
    curl_multi_cleanup(multi);
    curl_slist_free_all(headers);
}

static void push_response(lua_State *L, const struct transfer *t)
{
    lua_createtable(L, 0, 6);
    pg_net_set(L, "rc", t->rc);
    pg_net_set(L, "code", t->status);
    pg_net_set(L, "milliseconds", t->total_ms);
    lua_pushlstring(L, t->body, t->oversized ? 0 : t->body_size);
    lua_setfield(L, -2, "body");
    if (t->headers) {
        lua_pushlstring(L, t->headers, t->header_size);
        lua_setfield(L, -2, "headers");
    }
    lua_createtable(L, 0, 3);
    pg_net_set(L, "proxy_tcp_ms", t->connect_ms);
    pg_net_set(L, "tls_ready_ms", t->tls_ms);
    if (t->status > 0)
        pg_net_set(L, "first_http_byte_ms", t->first_ms);
    lua_setfield(L, -2, "timings");
}

int pg_net_https(lua_State *L)
{
    int64_t began = pg_net_now();
    luaL_checktype(L, 1, LUA_TTABLE);
    luaL_checktype(L, 2, LUA_TTABLE);
    size_t count = lua_objlen(L, 1);
    luaL_argcheck(L, count && count <= MAX_BATCH, 1, "invalid batch size");
    int n = (int)count;
    int timeout = pg_net_number(L, 2, "timeout_ms", 15000);
    luaL_argcheck(L, timeout > 0, 2, "invalid timeout");
    lua_pushliteral(L, "official");
    lua_rawget(L, 2);
    bool official = lua_toboolean(L, -1);
    luaL_argcheck(L, !official || n == 1, 1, "official probe must be single");
    lua_pushliteral(L, "nonce");
    lua_rawget(L, 2);
    const char *nonce = NULL;
    if (!lua_isnil(L, -1)) {
        nonce = lua_type(L, -1) == LUA_TSTRING ? lua_tostring(L, -1) : NULL;
        luaL_argcheck(L, official && nonce && *nonce && lua_objlen(L, -1) <= 128 &&
            strspn(nonce, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_") ==
            lua_objlen(L, -1), 2, "invalid nonce");
    }

    /* Lua owns the buffers. Acquire all other resources after validating the
       arguments, and release them before any more Lua allocation can throw. */
    struct transfer *req = lua_newuserdata(L, count * sizeof(*req));
    memset(req, 0, count * sizeof(*req));
    if (official)
        req[0].headers = lua_newuserdata(L, HEADER_LIMIT);
    for (int i = 0; i < n; i++) {
        lua_rawgeti(L, 1, i+1);
        req[i].url = lua_type(L, -1) == LUA_TSTRING ? lua_tostring(L, -1) : NULL;
        req[i].rc = valid_url(req[i].url, lua_objlen(L, -1)) ?
                    CURLE_FAILED_INIT : CURLE_URL_MALFORMAT;
    }

    struct pg_proxy proxy = {0};
    if (!pg_net_proxy(L, 2, &proxy)) {
        for (int i = 0; i < n; i++)
            req[i].rc = CURLE_LOGIN_DENIED;
    } else if (began >= 0 && curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK) {
        /* Workers are single-threaded. Avoid resolver alarms with NOSIGNAL,
           and protect TLS writes from a relay closing its end mid-request. */
        struct sigaction ignore = {0}, saved;
        ignore.sa_handler = SIG_IGN;
        sigemptyset(&ignore.sa_mask);
        if (sigaction(SIGPIPE, &ignore, &saved) == 0) {
            run_batch(req, n, &proxy, began + timeout * INT64_C(1000000), official, nonce);
            sigaction(SIGPIPE, &saved, NULL);
        }
        curl_global_cleanup();
    }
    pg_net_clear(&proxy, sizeof(proxy));
    lua_createtable(L, n, 0);
    for (int i = 0; i < n; i++) {
        push_response(L, &req[i]);
        lua_rawseti(L, -2, i+1);
    }
    return 1;
}
