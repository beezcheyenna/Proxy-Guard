if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P("package/src/net-https.c")
s=p.read_text()
def rep(old,new):
 global s
 assert s.count(old)==1,(old,s.count(old))
 s=s.replace(old,new)
rep('#include <signal.h>','''#include <openssl/ssl.h>
#include <openssl/ech.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <signal.h>''')
rep("    const char *url;","""    const char *url;
    const char *ech_status;
    const struct pg_ech *ech;
    struct pg_ech *retry;
    bool rejected, doh;
    unsigned age;""")
rep("    if (t->headers)\n        memcpy",r"""    if (t->doh && size * count >= 4 && !strncasecmp(bytes, "Age:", 4)) {
        size_t i = 4, n = size * count;
        while (i < n && (bytes[i] == ' ' || bytes[i] == '\t'))
            i++;
        unsigned age = 0;
        for (; i < n && bytes[i] >= '0' && bytes[i] <= '9'; i++)
            age = age > 86400 ? 0x80000000U : age * 10 + (bytes[i]-'0');
        if (age > t->age)
            t->age = age;
    }
    if (t->headers)
        memcpy""")
rep("static CURLcode configure(",r"""/* Only an authenticated rejection of the outer handshake can trigger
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
    if (outer && X509_check_host(cert, outer, 0, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, NULL) == 1) {
        unsigned char *list = NULL;
        size_t len = 0;
        t->rejected = true;
        if (t->retry && SSL_ech_get1_retry_config((SSL *)ssl, &list, &len) == 1 && list)
            pg_ech_config(t->retry, list, len);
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

static CURLcode configure(""")
rep('        SET(SSL_SESSIONID_CACHE, 0L);','''        SET(SSL_SESSIONID_CACHE, 0L);
        if (t->ech) {
            SET(ECH, "hard");
            SET(ECH, t->ech->option);
            SET(SSL_CTX_FUNCTION, ech_context);
            SET(SSL_CTX_DATA, t);
        }''')
rep('        headers = curl_slist_append(NULL, "Cache-Control: no-cache");','''        headers = curl_slist_append(NULL, req[0].doh ?
                                    "Accept: application/dns-message" : "Cache-Control: no-cache");''')
rep("            t->total_ms = timing(t->easy, CURLINFO_TOTAL_TIME_T);",'''            if (t->doh) {
                char *type = NULL;
                if (curl_easy_getinfo(t->easy, CURLINFO_CONTENT_TYPE, &type) != CURLE_OK ||
                    !type || strcasecmp(type, "application/dns-message"))
                    t->rc = CURLE_WEIRD_SERVER_REPLY;
            }
            t->total_ms = timing(t->easy, CURLINFO_TOTAL_TIME_T);''')
rep('static void push_response(','''/* RFC 8484 over the same authenticated SOCKS5h path and CA store.
   This separate GET never carries a heartbeat nonce. libcurl's implicit
   DoH is disabled, including direct bootstrap DNS on the router. */
static void get_ech(struct pg_ech *cfg, struct pg_proxy *proxy, int64_t deadline)
{
    if (pg_ech_cached(proxy->port, cfg))
        return;
    int ms = remaining_ms(deadline) / 3;
    int64_t start = pg_net_now();
    if (ms < 100 || start < 0)
        return;
    if (ms > 1000)
        ms = 1000;
    struct transfer dns = { .url = pg_ech_doh, .doh = true, .rc = CURLE_FAILED_INIT };
    run_batch(&dns, 1, proxy, start + ms * INT64_C(1000000), true, NULL);
    if (dns.rc != CURLE_OK || dns.status != 200 ||
        !pg_ech_answer(cfg, (unsigned char *)dns.body, dns.body_size, dns.age)) {
        *cfg = (struct pg_ech){ .ttl = 10 };
    }
    pg_ech_cache(proxy->port, cfg);
}

static void official_request(struct transfer *t, struct pg_proxy *proxy,
                             int64_t deadline, const char *nonce)
{
    struct pg_ech cfg = {0}, replacement = {0};
    get_ech(&cfg, proxy, deadline);
    bool retry = false;
    for (;;) {
        const char *url = t->url;
        char *headers = t->headers;
        bool enabled = cfg.option[0] != 0;
        *t = (struct transfer){ .url = url, .headers = headers, .rc = CURLE_FAILED_INIT,
                                .ech = enabled ? &cfg : NULL, .retry = retry ? NULL : &replacement };
        run_batch(t, 1, proxy, deadline, true, nonce);
        t->ech = t->retry = NULL;
        if (!enabled) {
            t->ech_status = retry ? "fallback" : "unavailable";
            return;
        }
        t->ech_status = t->rc == CURLE_OK ? "accepted" : "attempted";
        if (!t->rejected || t->rc != CURLE_ECH_REQUIRED || t->status ||
            t->header_size || t->body_size || !remaining_ms(deadline))
            return;
        /* One verified key rotation, then at most one ordinary TLS 1.3
           connection. All attempts consume the same monotonic deadline. */
        if (!retry && replacement.option[0] && strcmp(cfg.option, replacement.option)) {
            replacement.ttl = cfg.ttl < 60 ? cfg.ttl : 60;
            cfg = replacement;
        } else {
            cfg = (struct pg_ech){ .ttl = 10 };
        }
        retry = true;
        pg_ech_cache(proxy->port, &cfg);
    }
}

static void push_response(''')
rep('    pg_net_set(L, "rc", t->rc);','''    if (t->ech_status) {
        lua_pushstring(L, t->ech_status);
        lua_setfield(L, -2, "ech");
    }
    pg_net_set(L, "rc", t->rc);''')
rep('            run_batch(req, n, &proxy, began + timeout * INT64_C(1000000), official, nonce);','''            int64_t deadline = began + timeout * INT64_C(1000000);
            if (official && req[0].rc != CURLE_URL_MALFORMAT &&
                (!strcmp(req[0].url, "https://hb.pghb.app/") ||
                 !strcmp(req[0].url, "https://hb.pghb.app/f")))
                official_request(req, &proxy, deadline, nonce);
            else
                run_batch(req, n, &proxy, deadline, official, nonce);''')
p.write_text(s)
p=P('package/root/usr/lib/proxy-guard/extensions.lua')
s=p.read_text();k="timings=timings,request_ms=ms,received_http_status=";assert s.count(k)==1
p.write_text(s.replace(k,"timings=timings,request_ms=ms,ech=response.ech,received_http_status="))

