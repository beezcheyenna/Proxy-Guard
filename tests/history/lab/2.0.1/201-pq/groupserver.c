#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <sys/socket.h>
int local_server(int fd,const char *pem,const char *groups) {
 struct timeval t={5,0};
 setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t));
 setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t));
 SSL_CTX *ctx=SSL_CTX_new(TLS_server_method());SSL *s=NULL;int r=-1;
 if(!ctx||!SSL_CTX_set_min_proto_version(ctx,TLS1_3_VERSION) ||
   !SSL_CTX_set_max_proto_version(ctx,TLS1_3_VERSION) ||
   !SSL_CTX_use_certificate_chain_file(ctx,pem) ||
   !SSL_CTX_use_PrivateKey_file(ctx,pem,SSL_FILETYPE_PEM) ||
   !SSL_CTX_set1_groups_list(ctx,groups))goto done;
 s=SSL_new(ctx);
 if(!s||!SSL_set_fd(s,fd))goto done;
 r=0;
 if(SSL_accept(s)!=1)goto done;
 const char *sn=SSL_get_servername(s,TLSEXT_NAMETYPE_host_name);
 fprintf(stderr,"TLSv1.3 group=%s SNI=%s cipher=%s\n",SSL_get0_group_name(s),sn?sn:"-",SSL_get_cipher_name(s));
 char b[2048];int n=SSL_read(s,b,sizeof b-1);
 if(n<1||!sn||strcmp(sn,"unit.test"))goto done;
 b[n]=0;
 if(strstr(b,"GET /official ")) {
  if(!strstr(b,"X-PGHB-Nonce: test_01")||strcmp(SSL_get0_group_name(s),"X25519MLKEM768"))goto done;
 } else if(!strstr(b,"GET /ordinary ")||strstr(b,"X-PGHB-Nonce:"))goto done;
 const char resp[]="HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\nX-Local: yes\r\n\r\nok";
 if(SSL_write(s,resp,sizeof(resp)-1)==sizeof(resp)-1)r=1;
 SSL_shutdown(s);
done:
 if(r!=1)ERR_print_errors_fp(stderr);
 SSL_free(s);SSL_CTX_free(ctx);return r;
}
