#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#include "permit.c"
#include <stdio.h>
#include <assert.h>
#include <sys/syscall.h>
int main(void){
 for(int contended=0;contended<2;contended++){
  struct batch b={0};uint32_t stamp=htonl(1);
  struct nlmsghdr *m=message(&b,NFNL_MSG_BATCH_BEGIN,0);
  assert(m);
  if(contended) assert(attribute(&b,m,NFNL_BATCH_GENID,&stamp,sizeof(stamp)));
  assert(elements(&b,"service_ifaces",NULL,false));
  assert(message(&b,NFNL_MSG_BATCH_END,0));
  printf("service_ifaces revoke contended=%d bytes=%zu sendto=%ld protocol=%d\n",contended,b.used,(long)SYS_sendto,NETLINK_NETFILTER);
 }
}
