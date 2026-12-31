/* SPDX-License-Identifier: MIT */
#include "net.h"
#include <fcntl.h>
#include <openssl/ssl.h>
#include <openssl/ech.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* RFC 8484 GET, IN HTTPS (65), ID 0. Only the normalized DNS name
   leaves here. The origin, port and A/AAAA lookup stay with SOCKS5h. */
bool pg_ech_query(struct pg_ech_query *q, const char *url, int port)
{
    static const char prefix[] = "https://cloudflare-dns.com/dns-query?dns=";
    unsigned char wire[12 + 255 + 4] = { [2] = 1, [5] = 1 };
    const char *host = url + 8; /* valid_url already checked HTTPS and DNS labels */
    size_t n = strcspn(host, "/?#"), at = 0;
    if (!n || n > 253)
        return false;
    for (size_t i = 0; i < n; ) {
        size_t label = at++;
        while (i < n && host[i] != '.') {
            unsigned char c = (unsigned char)host[i++];
            q->name[at++] = c >= 'A' && c <= 'Z' ? c + ('a'-'A') : c;
        }
        if (at-label < 2 || at-label > 64)
            return false;
        q->name[label] = (unsigned char)(at-label-1);
        i++;
    }
    q->name[at++] = 0;
    q->length = at;
    memcpy(wire+12, q->name, at);
    wire[12+at+1] = 65;
    wire[12+at+3] = 1;
    memcpy(q->url, prefix, sizeof(prefix)-1);
    unsigned char *encoded = (unsigned char *)q->url + sizeof(prefix)-1;
    _Static_assert(sizeof(prefix) + 4*((sizeof(wire)+2)/3) <= sizeof(q->url), "DoH URI");
    int len = EVP_EncodeBlock(encoded, wire, (int)(12+at+4));
    if (len <= 0)
        return false;
    for (int i = 0; i < len; i++) {
        if (encoded[i] == '+') encoded[i] = '-';
        if (encoded[i] == '/') encoded[i] = '_';
        if (encoded[i] == '=') encoded[i] = 0;
    }
    /* Include the proxy port in the cache key, never in the DNS query. */
    wire[10] = (unsigned char)(port >> 8);
    wire[11] = (unsigned char)port;
    return EVP_Digest(wire+10, at+2, q->key, NULL, EVP_sha256(), NULL) == 1;
}

static unsigned u16(const unsigned char *p)
{
    return (unsigned)p[0] << 8 | p[1];
}

/* Only accept the direct, same-origin ServiceMode binding. Never follow
   aliases, alternate ports, hints or unknown mandatory parameters. */
bool pg_ech_answer(struct pg_ech *out, const struct pg_ech_query *q,
                   const unsigned char *msg, size_t len, unsigned age)
{
    const size_t qend = 12 + q->length;
    if (len < qend + 4 || u16(msg) || (u16(msg+2) & 0xfa0f) != 0x8000 ||
        u16(msg+4) != 1 || !u16(msg+6) || u16(msg+6) > 32 ||
        memcmp(msg+12, q->name, q->length) || u16(msg+qend) != 65 || u16(msg+qend+2) != 1)
        return false;
    size_t pos = qend+4;
    unsigned best = 65536, ttl = 0;
    const unsigned char *chosen = NULL;
    size_t size = 0;
    for (unsigned i = 0; i < u16(msg+6); i++) {
        if (len-pos >= 2 && u16(msg+pos) == 0xc00c)
            pos += 2;
        else if (len-pos >= q->length && !memcmp(msg+pos, q->name, q->length))
            pos += q->length;
        else
            return false;
        if (len-pos < 10 || u16(msg+pos) != 65 || u16(msg+pos+2) != 1)
            return false;
        unsigned seconds = (u16(msg+pos+4) << 16) | u16(msg+pos+6);
        size_t rdlen = u16(msg+pos+8);
        pos += 10;
        if (rdlen < 3 || rdlen > len-pos || !u16(msg+pos))
            return false;
        size_t end = pos+rdlen;
        unsigned priority = u16(msg+pos);
        if (msg[pos+2] || priority >= best) {
            pos = end;
            continue;
        }
        pos += 3;
        int last = -1;
        const unsigned char *cfg = NULL;
        size_t bytes = 0;
        while (pos < end) {
            if (end-pos < 4)
                return false;
            int key = u16(msg+pos);
            size_t n = u16(msg+pos+2);
            pos += 4;
            if (key <= last || n > end-pos)
                return false;
            last = key;
            if (key == 0 || key == 2 || key == 3) {
                cfg = NULL;
                pos = end;
                break;
            }
            if (key == 5) {
                cfg = msg+pos;
                bytes = n;
            }
            pos += n;
        }
        if (cfg && seconds < 0x80000000U && seconds > age) {
            best = priority;
            ttl = seconds-age;
            chosen = cfg;
            size = bytes;
        }
    }
    if (!chosen || !pg_ech_config(out, chosen, size))
        return false;
    out->ttl = ttl > 300 ? 300 : ttl;
    return true;
}

/* Let the bundled TLS library parse and select supported ECHConfig versions. */
bool pg_ech_config(struct pg_ech *out, const unsigned char *bytes, size_t len)
{
    if (!bytes || len < 6 || len > PG_ECH_LIMIT || u16(bytes) != len-2)
        return false;
    struct pg_ech candidate = { .option = "ecl:" };
    int n = EVP_EncodeBlock((unsigned char *)candidate.option+4, bytes, (int)len);
    if (n <= 0)
        return false;
    BIO *in = BIO_new_mem_buf(candidate.option+4, n);
    OSSL_ECHSTORE *store = OSSL_ECHSTORE_new(NULL, NULL);
    int count = 0;
    bool valid = store && in && OSSL_ECHSTORE_read_echconfiglist(store, in) == 1 &&
                 OSSL_ECHSTORE_num_entries(store, &count) == 1 && count > 0;
    BIO_free(in);
    OSSL_ECHSTORE_free(store);
    if (valid)
        *out = candidate;
    return valid;
}

/* The probe worker is short-lived. Share only the public configuration
   and a monotonic expiry, never URLs, response bodies or SOCKS credentials. */
struct cached_ech {
    int64_t expires;
    unsigned char key[32];
    struct pg_ech cfg;
};

static int runtime_dir(void)
{
    int dir = open(PG_NET_RUNTIME, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_RDONLY);
    if (dir < 0)
        return -1;
    struct stat st;
    if (fstat(dir, &st) != 0 || st.st_uid != geteuid() || (st.st_mode & 0077)) {
        close(dir);
        return -1;
    }
    return dir;
}

/* Keep tmpfs bounded. Probe several slots so that hosts sharing an
   index can still be cached together. A key mismatch is always a miss. */
#define ECH_SLOTS 64U
#define ECH_PROBES 8U
static void cache_name(char name[24], const struct pg_ech_query *q, unsigned probe)
{
    snprintf(name, 24, "https-ech-v2-%02x", (q->key[0] + probe) % ECH_SLOTS);
}

static bool read_slot(int dir, const char *name, int64_t now, struct cached_ech *out)
{
    int f = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (f < 0)
        return false;
    struct stat st;
    struct cached_ech entry;
    bool ok = !fstat(f, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
              !(st.st_mode & 0077) && st.st_size == sizeof(entry) &&
              read(f, &entry, sizeof(entry)) == sizeof(entry);
    close(f);
    if (!ok ||
        !entry.cfg.ttl || entry.cfg.ttl > (entry.cfg.option[0] ? 300U : 10U) ||
        entry.expires <= now || entry.expires-now > entry.cfg.ttl * INT64_C(1000000000) ||
        entry.cfg.option[sizeof(entry.cfg.option)-1] ||
        (entry.cfg.option[0] && strncmp(entry.cfg.option, "ecl:", 4)))
        return false;
    *out = entry;
    return true;
}

/* Prefer an identical key, then an empty slot or the earliest expiry.
   Concurrent writers replace only complete files with renameat(). */
static bool find_slot(int dir, const struct pg_ech_query *q, int64_t now,
                      char name[24], struct pg_ech *result)
{
    int64_t oldest = INT64_MAX;
    unsigned picked = 0;
    for (unsigned i = 0; i < ECH_PROBES; i++) {
        struct cached_ech e;
        cache_name(name, q, i);
        bool used = read_slot(dir, name, now, &e);
        if (used && !memcmp(e.key, q->key, sizeof(e.key))) {
            if (result)
                *result = e.cfg;
            return true;
        }
        int64_t expires = used ? e.expires : 0;
        if (expires < oldest) {
            oldest = expires;
            picked = i;
        }
    }
    cache_name(name, q, picked);
    return false;
}

bool pg_ech_cached(const struct pg_ech_query *q, struct pg_ech *cfg)
{
    int dir = runtime_dir();
    if (dir < 0)
        return false;
    int64_t now = pg_net_now();
    char name[24];
    bool hit = now >= 0 && find_slot(dir, q, now, name, cfg);
    close(dir);
    return hit;
}

void pg_ech_cache(const struct pg_ech_query *q, const struct pg_ech *cfg)
{
    int64_t now = pg_net_now();
    if (now < 0 || !cfg->ttl || cfg->ttl > (cfg->option[0] ? 300U : 10U))
        return;
    int dir = runtime_dir();
    if (dir < 0)
        return;
    char name[24], tmp[64];
    find_slot(dir, q, now, name, NULL);
    snprintf(tmp, sizeof(tmp), "%s.%ld", name, (long)getpid());
    int f = openat(dir, tmp, O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600);
    if (f >= 0) {
        struct cached_ech entry = { .expires = now + cfg->ttl * INT64_C(1000000000),
                                    .cfg = *cfg };
        memcpy(entry.key, q->key, sizeof(entry.key));
        bool ok = write(f, &entry, sizeof(entry)) == sizeof(entry);
        if (close(f) != 0 || !ok || renameat(dir, tmp, dir, name) != 0)
            unlinkat(dir, tmp, 0);
    }
    close(dir);
}
