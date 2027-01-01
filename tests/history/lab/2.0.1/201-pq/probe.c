#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#include <curl/curl.h>
#include <stdio.h>
#include <string.h>
int main(int argc,char **argv){
 if(curl_global_init(CURL_GLOBAL_DEFAULT))return 1;
 curl_version_info_data *v=curl_version_info(CURLVERSION_NOW);
 printf("%s\n",curl_version());
 for(const char *const *s=v->protocols;*s;s++)printf("%s ",*s);
 printf("IPv6=%d\n",!!(v->features&CURL_VERSION_IPV6));
 if(!(v->features&CURL_VERSION_IPV6)||strcmp(v->version,"8.23.0")||strcmp(v->ssl_version,"OpenSSL/3.5.10"))return 2;
 CURL *c=curl_easy_init();
 curl_easy_setopt(c,CURLOPT_PROXY,"");
 curl_easy_setopt(c,CURLOPT_URL,argv[1]);
 curl_easy_setopt(c,CURLOPT_TIMEOUT_MS,3000L);
 CURLcode e=curl_easy_perform(c);
 long code=0;curl_easy_getinfo(c,CURLINFO_RESPONSE_CODE,&code);
 printf(" HTTP %ld curl=%d\n",code,e);curl_easy_cleanup(c);curl_global_cleanup();
 return e||code!=200;
}
