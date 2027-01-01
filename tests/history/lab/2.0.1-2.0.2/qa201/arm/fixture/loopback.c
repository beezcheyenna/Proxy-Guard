#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <signal.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do {if(!(x)){fprintf(stderr,"fixture failed at line %d\n",__LINE__);exit(2);}}while(0)
static void getbytes(int fd,unsigned char *s,size_t len){
 while(len){ssize_t n=read(fd,s,len);CHECK(n>0);s+=n;len-=n;}
}
int main(int argc,char**argv){
 CHECK(argc==3);
 signal(SIGPIPE,SIG_IGN); alarm(100);setbuf(stdout,NULL);
 SSL_CTX *ctx=SSL_CTX_new(TLS_server_method());CHECK(ctx);
 CHECK(SSL_CTX_use_certificate_chain_file(ctx,argv[1])==1);
 CHECK(SSL_CTX_use_PrivateKey_file(ctx,argv[2],SSL_FILETYPE_PEM)==1);
 struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),.sin_port=htons(28042)};
 int s=socket(AF_INET,SOCK_STREAM,0);CHECK(s>=0);
 CHECK(bind(s,(void*)&a,sizeof(a))==0);CHECK(listen(s,2)==0);
 puts("ready");
 for(int i=0;i<3;i++){
  int fd=accept(s,NULL,NULL);CHECK(fd>=0);unsigned char head[260];
  getbytes(fd,head,2);CHECK(head[0]==5 && head[1]>0);getbytes(fd,head,head[1]);
  CHECK(write(fd,"\005\000",2)==2);
  getbytes(fd,head,5);CHECK(memcmp(head,"\005\001\000\003",4)==0);
  int n=head[4];getbytes(fd,head,n+2);CHECK(head[n]==1&&head[n+1]==187);head[n]=0;
  CHECK(!strcmp((char*)head,i==2?"mismatch.test":"unit.test"));
  CHECK(write(fd,"\005\000\000\001\177\000\000\001\155\212",10)==10);
  int v=i==0?TLS1_2_VERSION:TLS1_3_VERSION;
  CHECK(SSL_CTX_set_min_proto_version(ctx,v)==1);CHECK(SSL_CTX_set_max_proto_version(ctx,v)==1);
  SSL *o=SSL_new(ctx);CHECK(o && SSL_set_fd(o,fd)==1);int accepted=SSL_accept(o);
  if(i==2){ if(accepted==1){char b[16];CHECK(SSL_read(o,b,sizeof b)<=0);} puts("mismatch rejected");}
  else{
    CHECK(accepted==1);const char *sni=SSL_get_servername(o,TLSEXT_NAMETYPE_host_name);CHECK(sni && strcmp(sni,"unit.test")==0);
    char buf[4096]={0};int used=0;
    while(!strstr(buf,"\r\n\r\n")){int k=SSL_read(o,buf+used,sizeof(buf)-used-1);CHECK(k>0);used+=k;}
    CHECK(strstr(buf,"GET /arm-test HTTP/1.1")&&strstr(buf,"User-Agent: curl/8.23.0"));
    printf("%s %s %s curl/8.23.0\n",SSL_get_version(o),SSL_get_cipher_name(o),sni);
    const char *resp="HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    CHECK(SSL_write(o,resp,strlen(resp))==(int)strlen(resp));SSL_shutdown(o);
  }
  SSL_free(o);close(fd);
 }
 close(s);SSL_CTX_free(ctx);return 0;
}
