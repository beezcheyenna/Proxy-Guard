/* SPDX-License-Identifier: MIT */
/* Test-only TLS endpoint. Use nghttp2's real HPACK decoder and response
   framing; every connection is supplied on stdin by the loopback relay. */
#include <nghttp2/nghttp2.h>
#include <sys/socket.h>
#include <sys/time.h>

struct exchange {
    char path[1024];
    int32_t stream;
    int nonce;
    size_t size;
    uint8_t body[8192];
};

static int alpn(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                const unsigned char *in, unsigned int len, void *arg)
{
    (void)ssl;
    static const unsigned char h2[] = "\002h2";
    static const unsigned char h1[] = "\010http/1.1";
    unsigned char *selected = NULL;
    int second = !strcmp(arg, "h2");
    if (SSL_select_next_proto(&selected, outlen, second ? h2 : h1,
                              second ? sizeof(h2)-1 : sizeof(h1)-1,
                              in, len) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = selected;
    return SSL_TLSEXT_ERR_OK;
}

static int header(nghttp2_session *session, const nghttp2_frame *frame,
                  const uint8_t *k, size_t n, const uint8_t *v, size_t m,
                  uint8_t flags, void *user)
{
    (void)session; (void)flags;
    struct exchange *x = user;
    if (n == 5 && !memcmp(k, ":path", n) && m < sizeof(x->path)) {
        memcpy(x->path, v, m);
        x->stream = frame->hd.stream_id;
    }
    if (n == 12 && !memcmp(k, "x-pghb-nonce", n))
        x->nonce++;
    return 0;
}

static nghttp2_ssize payload(nghttp2_session *s, int32_t id, uint8_t *buf,
                             size_t len, uint32_t *flags, nghttp2_data_source *src, void *user)
{
    (void)s; (void)id; (void)src;
    struct exchange *x = user;
    if (len < x->size)
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    memcpy(buf, x->body, x->size);
    *flags = NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)x->size;
}

static int send_frames(SSL *ssl, nghttp2_session *h)
{
    const uint8_t *bytes;
    nghttp2_ssize n;
    while ((n = nghttp2_session_mem_send2(h, &bytes)) > 0)
        CHECK(SSL_write(ssl, bytes, (int)n) == n);
    CHECK(n == 0);
    return 0;
}

static int h2_reply(SSL *ssl, const char *filename)
{
    struct exchange x = {0};
    nghttp2_session *h;
    nghttp2_session_callbacks *cb;
    CHECK(nghttp2_session_callbacks_new(&cb) == 0);
    nghttp2_session_callbacks_set_on_header_callback(cb, header);
    CHECK(nghttp2_session_server_new(&h, cb, &x) == 0);
    nghttp2_session_callbacks_del(cb);
    CHECK(nghttp2_submit_settings(h, NGHTTP2_FLAG_NONE, NULL, 0) == 0);
    CHECK(send_frames(ssl, h) == 0);
    while (!x.stream) {
        unsigned char packet[16384];
        int n = SSL_read(ssl, packet, sizeof(packet));
        CHECK(n > 0 && nghttp2_session_mem_recv2(h, packet, (size_t)n) == n);
    }
    printf("GET %s HTTP/2 nonce=%d\n", x.path, x.nonce);
    fflush(stdout);
    FILE *file = fopen(filename, "rb");
    CHECK(file);
    char status[4], type[80];
    CHECK(fscanf(file, "%3s %79s\n", status, type) == 2);
    x.size = fread(x.body, 1, sizeof(x.body), file);
    fclose(file);
#define NV(k,v) {(uint8_t *)(k),(uint8_t *)(v),strlen(k),strlen(v),NGHTTP2_NV_FLAG_NONE}
    nghttp2_nv fields[] = {NV(":status", status), NV("content-type", type),
                           NV("x-pghb-ip", "203.0.113.7"), NV("x-pghb-nonce", "fixture123")};
    size_t count = x.nonce ? 4 : !strcmp(type, "application/dns-message") ? 2 : 3;
    nghttp2_data_provider2 data = { .read_callback = payload };
    CHECK(nghttp2_submit_response2(h, x.stream, fields, count, x.size ? &data : NULL) == 0);
    CHECK(send_frames(ssl, h) == 0);
    /* An immediate close would reset the stream while the client is
       writing its SETTINGS ACK. Each probe closes its own connection. */
    struct timeval timeout = { .tv_sec = 1 };
    setsockopt(0, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    unsigned char tail[4096];
    while (SSL_read(ssl, tail, sizeof(tail)) > 0) { }
    nghttp2_session_del(h);
    return 0;
}
