#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
/* SPDX-License-Identifier: MIT */
/* Single loopback TLS connection on stdin, launched by native_ech.py. */
#include <openssl/ssl.h>
#include <openssl/ech.h>
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <stdlib.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"server failure at %d\n",__LINE__); \
    ERR_print_errors_fp(stderr); return 2; } } while (0)
int main(int argc, char **argv)
{
    CHECK(argc == 6);
    signal(SIGPIPE, SIG_IGN);
    alarm(8);
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    CHECK(ctx);
    int version = !strcmp(argv[4],"12") ? TLS1_2_VERSION : TLS1_3_VERSION;
    CHECK(SSL_CTX_set_min_proto_version(ctx,version));
    CHECK(SSL_CTX_set_max_proto_version(ctx,version));
    CHECK(SSL_CTX_use_certificate_file(ctx,argv[1],SSL_FILETYPE_PEM) == 1);
    CHECK(SSL_CTX_use_PrivateKey_file(ctx,argv[2],SSL_FILETYPE_PEM) == 1);
    if (strcmp(argv[3],"-")) {
        BIO *in = BIO_new_file(argv[3],"r");
        OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL,NULL);
        CHECK(in && es && OSSL_ECHSTORE_read_pem(es,in,OSSL_ECH_FOR_RETRY) == 1);
        CHECK(SSL_CTX_set1_echstore(ctx,es) == 1);
        OSSL_ECHSTORE_free(es);
        BIO_free(in);
    }
    SSL *s = SSL_new(ctx);
    CHECK(s && SSL_set_fd(s,0));
    if (SSL_accept(s) != 1) {
        puts("rejected");
        ERR_print_errors_fp(stderr);
        return 0;
    }
    char *inner=NULL,*outer=NULL;
    int status=SSL_ech_get1_status(s,&inner,&outer);
    printf("%s %d %s %s %s\n",SSL_get_version(s),status,inner?inner:"-",outer?outer:"-",
           SSL_get0_group_name(s) ? SSL_get0_group_name(s) : "-");
    OPENSSL_free(inner);OPENSSL_free(outer);
    char request[4096]={0};
    int n=SSL_read(s,request,sizeof(request)-1);
    if (n>0) {
        char *p=strstr(request,"\r\n");
        if (p) *p=0;
        printf("%s nonce=%d\n",request,p&&strstr(p+2,"X-PGHB-Nonce:")!=NULL);
        unsigned char reply[10240];
        FILE *file=fopen(argv[5],"rb");
        CHECK(file);
        size_t count=fread(reply,1,sizeof(reply),file);
        fclose(file);
        /* Echo the actual diagnostic nonce in this offline integration fixture. */
        char *src = p ? strstr(p+2, "X-PGHB-Nonce: ") : NULL;
        char *dst = memmem(reply, count, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 32);
        if (dst) {
            CHECK(src && strcspn(src+14, "\r\n") == 32);
            memcpy(dst,src+14,32);
        }
        CHECK(count && SSL_write(s,reply,(int)count)==(int)count);
    }
    SSL_shutdown(s);
    SSL_free(s);SSL_CTX_free(ctx);
    return 0;
}

