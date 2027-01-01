#include <errno.h>
#include <time.h>
struct qatrace {
 int reason,busy,urgent,ok,nsend;
 long long prev0,prev1,poll0,requested,poll1,status0,status1,trigger,mutex,unlock,locked,send0,send1,ack,done,last_scan,since,sched;
};
extern _Thread_local struct qatrace qt;
static inline long long tick(void){
 struct timespec t;
 int tmp=errno;
 clock_gettime(CLOCK_MONOTONIC,&t);
 errno=tmp;
 return 1000000000LL*t.tv_sec+t.tv_nsec;
}
