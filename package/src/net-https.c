/* SPDX-License-Identifier: MIT */
#include "net.h"
#include <arpa/inet.h>
#include <curl/curl.h>
#include <openssl/ssl.h>
#include <openssl/ech.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <signal.h>
#include <errno.h>
#include <poll.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#define BODY_LIMIT 4096
#define HEADER_LIMIT 32768
#define MAX_BATCH 2

struct target {
    struct pg_ech_query query;
    struct pg_ech cfg, replacement;
    bool retried;
};

struct transfer {
    const char *url;
    struct target *target;
    bool rejected, doh;
    unsigned age;
    CURL *easy;
    CURLcode rc;
    bool added, complete, oversized;
    long status;
    int total_ms, connect_ms, tls_ms, first_ms;
    int64_t started, deadline;
    const struct pg_proxy *proxy;
    size_t body_size, header_size;
    char body[BODY_LIMIT];
    char *headers;
};

/* Even a libcurl build missing proxy support must not open an origin socket. */
static curl_socket_t local_socket(void *data, curlsocktype purpose, struct curl_sockaddr *addr)
{
    const struct transfer *transfer = data;
    const struct pg_proxy *proxy = transfer->proxy;
    struct sockaddr_in in;
    if (purpose != CURLSOCKTYPE_IPCXN || addr->family != AF_INET ||
        (addr->socktype & ~(SOCK_CLOEXEC | SOCK_NONBLOCK)) != SOCK_STREAM ||
        (addr->protocol != 0 && addr->protocol != IPPROTO_TCP) || addr->addrlen < sizeof(in))
        return CURL_SOCKET_BAD;
    memcpy(&in, &addr->addr, sizeof(in));
    if (in.sin_family != AF_INET || in.sin_addr.s_addr != htonl(INADDR_LOOPBACK) || ntohs(in.sin_port) != proxy->port)
        return CURL_SOCKET_BAD;
    /* libcurl may request creation flags along with the socket type. */
    if (!proxy->username[0])
        return socket(AF_INET, addr->socktype | SOCK_CLOEXEC, addr->protocol);
    int fd = socket(AF_INET, addr->socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, addr->protocol);
    if (fd < 0)
        return fd;
    // With credentials, supply libcurl with an already connected and
    // verified socket. It must not reconnect between this check and auth.
    int rc = connect(fd, (const struct sockaddr *)&in, sizeof(in));
    if (rc < 0 && errno == EINPROGRESS) {
        int64_t now = pg_net_now();
        if (now >= 0 && now < transfer->deadline) {
            int64_t left = (transfer->deadline - now) / 1000000;
            struct pollfd target = { .fd = fd, .events = POLLOUT };
            int error = -1;
            socklen_t length = sizeof(error);
            if (poll(&target, 1, left > 200 ? 200 : (int)left) == 1 &&
                !getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) && !error)
                rc = 0;
        }
    }
    if (!rc && pg_net_peer(fd, proxy->port, transfer->deadline))
        return fd;
    close(fd);
    return CURL_SOCKET_BAD;
}

static int connected_socket(void *data, curl_socket_t fd, curlsocktype purpose)
{
    (void)data;
    return fd != CURL_SOCKET_BAD && purpose == CURLSOCKTYPE_IPCXN ?
        CURL_SOCKOPT_ALREADY_CONNECTED : CURL_SOCKOPT_ERROR;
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
    if (t->doh && n >= 4 && !strncasecmp(bytes, "Age:", 4)) {
        size_t i = 4;
        while (i < n && (bytes[i] == ' ' || bytes[i] == '\t'))
            i++;
        unsigned age = 0;
        for (; i < n && bytes[i] >= '0' && bytes[i] <= '9'; i++)
            age = age > 86400 ? 0x80000000U : age * 10 + (bytes[i]-'0');
        if (age > t->age)
            t->age = age;
    }
    if (t->headers)
        memcpy(t->headers + t->header_size, bytes, n);
    t->header_size += n;
    return n;
}

/* Validate the public name separately. The inner hostname is still
   checked by libcurl on every successful HTTP connection. */
static bool verified_outer(const SSL *ssl, X509 *cert, const char *name)
{
    if (!name || !*name || *name == '.')
        return false;
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    X509_STORE *trust = SSL_CTX_get_cert_store(SSL_get_SSL_CTX(ssl));
    bool ok = false;
    if (ctx && trust && X509_STORE_CTX_init(ctx, trust, cert, SSL_get_peer_cert_chain(ssl)) == 1 &&
        X509_STORE_CTX_set_default(ctx, "ssl_server") == 1) {
        X509_VERIFY_PARAM *param = X509_STORE_CTX_get0_param(ctx);
        X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        ok = X509_VERIFY_PARAM_set1_host(param, name, 0) == 1 && X509_verify_cert(ctx) == 1;
    }
    X509_STORE_CTX_free(ctx);
    return ok;
}

/* Only an authenticated rejection of the outer handshake can trigger
   another connection. Do not retry bad certificates, invalid HRR, broken
   transports, HTTP failures, or any request which sent application data. */
static void observe_rejection(const SSL *ssl, int where, int ret)
{
    if (where != (SSL_CB_WRITE | SSL_CB_ALERT) || (ret & 255) != SSL_AD_ECH_REQUIRED ||
        SSL_get_verify_result(ssl) != X509_V_OK)
        return;
    struct transfer *t = SSL_CTX_get_app_data(SSL_get_SSL_CTX(ssl));
    X509 *cert = SSL_get0_peer_certificate(ssl);
    if (!t || !cert)
        return;
    /* Preserve the TLS error queue for libcurl. */
    int marked = ERR_set_mark();
    char *inner = NULL, *outer = NULL;
    SSL_ech_get1_status((SSL *)ssl, &inner, &outer);
    if (verified_outer(ssl, cert, outer)) {
        unsigned char *list = NULL;
        size_t len = 0;
        t->rejected = true;
        if (t->target && !t->target->retried && SSL_ech_get1_retry_config((SSL *)ssl, &list, &len) == 1 && list)
            pg_ech_config(&t->target->replacement, list, len);
        OPENSSL_free(list);
    }
    OPENSSL_free(inner);
    OPENSSL_free(outer);
    if (marked)
        ERR_pop_to_mark();
    else
        ERR_clear_error();
}

static CURLcode ech_context(CURL *easy, void *ctx, void *user)
{
    (void)easy;
    if (!SSL_CTX_set_app_data((SSL_CTX *)ctx, user))
        return CURLE_SSL_CONNECT_ERROR;
    SSL_CTX_set_info_callback(ctx, observe_rejection);
    return CURLE_OK;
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
    t->proxy = proxy;
    SET(OPENSOCKETDATA, t);
    /* Never negotiate ambient GSSAPI credentials with the listener. */
    SET(SOCKS5_AUTH, (long)CURLAUTH_BASIC);
    if (proxy->username[0]) {
        SET(SOCKOPTFUNCTION, connected_socket);
        SET(PROXYUSERNAME, proxy->username);
        SET(PROXYPASSWORD, proxy->password);
    }
#if LIBCURL_VERSION_NUM >= 0x075500
    SET(PROTOCOLS_STR, "https");
#else
    SET(PROTOCOLS, (long)CURLPROTO_HTTPS);
#endif
    /* Negotiate h2 or HTTP/1.1 during TLS. Never replay HTTP errors. */
    SET(HTTP_VERSION, (long)CURL_HTTP_VERSION_2TLS);
    SET(FOLLOWLOCATION, 0L);
    SET(SSL_VERIFYPEER, 1L);
    SET(SSL_VERIFYHOST, 2L);
    /* Leave key exchange groups and initial key shares to bundled OpenSSL. */
    if (official) {
        SET(SSLVERSION, (long)CURL_SSLVERSION_TLSv1_3 |
                        (long)CURL_SSLVERSION_MAX_TLSv1_3);
        SET(SSL_SESSIONID_CACHE, 0L);
    } else {
        SET(SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2);
    }
    if (t->target && t->target->cfg.option[0]) {
        SET(ECH, "hard");
        SET(ECH, t->target->cfg.option);
        SET(SSL_CTX_FUNCTION, ech_context);
        SET(SSL_CTX_DATA, t);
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

static void start(CURLM *multi, struct transfer *t, struct pg_proxy *proxy,
                  struct curl_slist *headers, bool official, int64_t deadline)
{
    int timeout = remaining_ms(deadline);
    t->deadline = deadline;
    t->rc = timeout ? configure(t, proxy, headers, official, timeout) : CURLE_OPERATION_TIMEDOUT;
    if (t->rc == CURLE_OK) {
        t->started = pg_net_now();
        t->added = t->started >= 0 && curl_multi_add_handle(multi, t->easy) == CURLM_OK;
        t->rc = CURLE_FAILED_INIT; /* Require DONE even when only one peer succeeds. */
    }
}

/* A verified rejection is local to one transfer. Restart it immediately:
   another host in this batch may still be waiting for its first byte. */
static bool retry_ech(CURLM *multi, struct transfer *t, int64_t deadline)
{
    struct target *target = t->target;
    if (!target || !target->cfg.option[0] || !t->rejected || t->rc != CURLE_ECH_REQUIRED ||
        t->header_size || t->body_size || t->oversized || !remaining_ms(deadline))
        return false;
    long code = 0;
    if (curl_easy_getinfo(t->easy, CURLINFO_RESPONSE_CODE, &code) != CURLE_OK || code ||
        curl_multi_remove_handle(multi, t->easy) != CURLM_OK)
        return false;
    curl_easy_cleanup(t->easy);
    /* One authenticated rotation, then at most one non-ECH handshake.
       The original TLS floor, proxy, nonce and absolute deadline still apply. */
    if (!target->retried && target->replacement.option[0] &&
        strcmp(target->cfg.option, target->replacement.option)) {
        target->replacement.ttl = target->cfg.ttl < 60 ? target->cfg.ttl : 60;
        target->cfg = target->replacement;
    } else {
        target->cfg = (struct pg_ech){ .ttl = 10 };
    }
    target->retried = true;
    pg_ech_cache(&target->query, &target->cfg);
    *t = (struct transfer){ .url = t->url, .headers = t->headers, .target = target };
    return true;
}

static CURLcode perform(CURLM *multi, struct transfer *req, int n, int64_t deadline,
                        struct pg_proxy *proxy, struct curl_slist *headers, bool official)
{
    int running = 0;
    for (;;) {
        if (!remaining_ms(deadline))
            return CURLE_OPERATION_TIMEDOUT;
        if (curl_multi_perform(multi, &running) != CURLM_OK)
            return CURLE_FAILED_INIT;
        bool restarted = false;
        int left;
        CURLMsg *msg;
        while ((msg = curl_multi_info_read(multi, &left)) != NULL) {
            if (msg->msg != CURLMSG_DONE)
                continue;
            for (int i = 0; i < n; i++) {
                struct transfer *t = &req[i];
                if (t->easy != msg->easy_handle)
                    continue;
                t->rc = msg->data.result;
                t->complete = true;
                if (retry_ech(multi, t, deadline)) {
                    start(multi, t, proxy, headers, official, deadline);
                    restarted = true;
                }
                break;
            }
        }
        if (restarted)
            continue;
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
        headers = curl_slist_append(NULL, req[0].doh ?
                                    "Accept: application/dns-message" : "Cache-Control: no-cache");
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
    for (int i = 0; i < n; i++)
        if (req[i].rc != CURLE_URL_MALFORMAT)
            start(multi, &req[i], proxy, headers, official, deadline);
    CURLcode result = perform(multi, req, n, deadline, proxy, headers, official);
    for (int i = 0; i < n; i++) {
        struct transfer *t = &req[i];
        if (t->added) {
            if (!t->complete && result != CURLE_OK)
                t->rc = result;
            if (t->oversized)
                t->rc = CURLE_FILESIZE_EXCEEDED;
            curl_easy_getinfo(t->easy, CURLINFO_RESPONSE_CODE, &t->status);
            if (t->doh) {
                char *type = NULL;
                if (curl_easy_getinfo(t->easy, CURLINFO_CONTENT_TYPE, &type) != CURLE_OK ||
                    !type || strcasecmp(type, "application/dns-message"))
                    t->rc = CURLE_WEIRD_SERVER_REPLY;
            }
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

/* The encrypted DNS leg uses the same authenticated SOCKS5h route and
   CA store, TLS 1.3, no nonce and no recursive ECH query. A pair of cold
   origins shares ONE lookup budget, not two serial timeout windows. */
static void get_ech(struct transfer *req, int n, struct target *targets,
                    struct pg_proxy *proxy, int64_t deadline)
{
    struct transfer dns[MAX_BATCH] = {0};
    int lookup[MAX_BATCH] = {0}, count = 0;
    for (int i = 0; i < n; i++) {
        struct target *t = &targets[i];
        if (req[i].rc == CURLE_URL_MALFORMAT ||
            !pg_ech_query(&t->query, req[i].url, proxy->port))
            continue;
        req[i].target = t;
        if (pg_ech_cached(&t->query, &t->cfg))
            continue;
        int j = 0;
        while (j < count && strcmp(dns[j].url, t->query.url))
            j++;
        if (j == count) {
            dns[j].url = t->query.url;
            dns[j].doh = true;
            dns[j].rc = CURLE_FAILED_INIT;
            count++;
        }
        lookup[i] = j;
    }
    int ms = remaining_ms(deadline) / 3;
    int64_t start_ns = pg_net_now();
    if (!count || ms < 100 || start_ns < 0)
        return;
    if (ms > 1000)
        ms = 1000;
    run_batch(dns, count, proxy, start_ns + ms * INT64_C(1000000), true, NULL);
    for (int i = 0; i < n; i++) {
        struct target *t = req[i].target;
        if (!t || t->cfg.ttl)
            continue;
        struct transfer *d = &dns[lookup[i]];
        if (d->rc != CURLE_OK || d->status != 200 ||
            !pg_ech_answer(&t->cfg, &t->query, (unsigned char *)d->body, d->body_size, d->age))
            t->cfg = (struct pg_ech){ .ttl = 10 };
        pg_ech_cache(&t->query, &t->cfg);
    }
}

static void push_response(lua_State *L, const struct transfer *t)
{
    lua_createtable(L, 0, 6);
    if (t->target) {
        const char *status = t->target->cfg.option[0] ?
            (t->rc == CURLE_OK ? "accepted" : "attempted") :
            (t->target->retried ? "fallback" : "unavailable");
        lua_pushstring(L, status);
        lua_setfield(L, -2, "ech");
    }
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
    struct target *targets = lua_newuserdata(L, count * sizeof(*targets));
    memset(targets, 0, count * sizeof(*targets));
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
            int64_t deadline = began + timeout * INT64_C(1000000);
            if (!official || (req[0].url && req[0].rc != CURLE_URL_MALFORMAT &&
                (!strcmp(req[0].url, "https://hb.pghb.app/") ||
                 !strcmp(req[0].url, "https://hb.pghb.app/f"))))
                get_ech(req, n, targets, &proxy, deadline);
            run_batch(req, n, &proxy, deadline, official, nonce);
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
