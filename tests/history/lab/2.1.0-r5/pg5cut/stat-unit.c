#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#include <stdio.h>
#include <assert.h>
#include <signal.h>
#include "qa-time.h"
_Thread_local struct qatrace qt;
#include "lease-early.h"
int main(void){
  char line[700];struct pw_id expect={.pid=123,.start=777};
  int n=0;
  for (unsigned pending=0;pending<65536;pending++){
   size_t at=(size_t)snprintf(line,sizeof line,"123 (a)b\nc) S");
   for(int field=4;field<=32;field++)at+=(size_t)snprintf(line+at,sizeof line-at," %u",field==9?0:field==22?777:field==31?pending:1);
   qt.urgent=0;
   assert((early_stat(line,expect)>0)==((pending&256U)!=0));assert(qt.urgent==!!(pending&256U));n++;
   assert(early_stat(line,(struct pw_id){123,778})<0);n++;
   assert(early_stat(line,(struct pw_id){124,777})<0);n++;
  }
  assert(early_stat("123 (a) S 1 2",expect)<0);
  puts("Synthetic status parser passed all low-16 mask tests including ordinary nonfatal signals, leader name edge cases, pid/start mismatch and truncated input.");
  printf("assertion groups: %d plus truncation check\n",n);
}
