#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <time.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sched.h>
#include <linux/netlink.h>
typedef long long ns;
static ns tick(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000000000LL+t.tv_nsec;}
static int load(const char*path,char*text,int cap){
 int f=open(path,O_RDONLY|O_CLOEXEC);int n=f>=0?read(f,text,cap-1):0;
 if(f>=0)close(f);
 if(n<0)n=0;
 text[n]=0;return n;
}
struct row{ns start,end,cpu,wait;int tid,core,call,fd,protocol;long n;unsigned long cnt;char state,w[64];};
static struct row rows[18000];static int nr=0;
static int lookup(int pid,int fd){
 char path[112],link[100],line[2048];unsigned long uid=0;
 snprintf(path,sizeof path,"/proc/%d/fd/%d",pid,fd);
 int n=readlink(path,link,sizeof(link)-1);if(n<=0)return -1;
 link[n]=0;if(sscanf(link,"socket:[%lu]",&uid)!=1)return -2;
 FILE*f=fopen("/proc/net/netlink","r");if(!f)return -3;
 int result=-4;
 while(fgets(line,sizeof line,f)){
   char *save=NULL,*tok=strtok_r(line," \t\n",&save);int proto=-1;
   for(int i=0;tok;i++,tok=strtok_r(NULL," \t\n",&save)){
    if(i==1)proto=atoi(tok);
    if(i==9&&strtoul(tok,NULL,10)==uid){result=proto;break;}
   }
   if(result>=0)break;
 }
 fclose(f);return result;
}
static void sample(int pid,int tid){
 if(nr>=18000)return;
 struct row *e=&rows[nr];char file[112],text[1536];
 e->start=tick();e->tid=tid;e->protocol=-1;e->fd=-1;e->n=-1;e->call=-9;
 snprintf(file,sizeof file,"/proc/%d/task/%d/stat",pid,tid);
 if(!load(file,text,sizeof text))return;
 char *part=strrchr(text,')');if(!part)return;
 e->state=part[2];part+=4;
 for(int i=4;i<39;i++){part=strchr(part,' ');if(!part)return;part++;}
 e->core=atoi(part);
 snprintf(file,sizeof file,"/proc/%d/task/%d/schedstat",pid,tid);
 if(!load(file,text,sizeof text)||sscanf(text,"%lld %lld %lu",&e->cpu,&e->wait,&e->cnt)!=3)return;
 snprintf(file,sizeof file,"/proc/%d/task/%d/syscall",pid,tid);
 if(load(file,text,sizeof text)){
  unsigned long a=0,b=0;
  int got=sscanf(text,"%d %lx %*s %lx",&e->call,&a,&b);
  if(got==3&&e->call==SYS_sendto){
   e->fd=(int)a;e->n=(long)b;
   if(nr>0&&rows[nr-1].tid==tid&&rows[nr-1].fd==e->fd&&rows[nr-1].cnt==e->cnt&&rows[nr-1].protocol>=0)e->protocol=rows[nr-1].protocol;
   else e->protocol=lookup(pid,e->fd);
  }
 }
 if(e->state=='D'){
  snprintf(file,sizeof file,"/proc/%d/task/%d/wchan",pid,tid);
  if(load(file,e->w,sizeof e->w))e->w[strcspn(e->w," \t\n")]=0;
 }
 e->end=tick();nr++;
}
int main(int argc,char **argv){
 if(argc!=4||access("/etc/pgvm-fixture",F_OK)||access("/.proxy-guard-test-root",F_OK))return 21;
 int pid=atoi(argv[1]),target=atoi(argv[2]),delay=atoi(argv[3]);
 if(pid<10||target<10||delay<0||delay>1100)return 22;
 if(syscall(SYS_sched_getscheduler,0)!=SCHED_OTHER||getpriority(PRIO_PROCESS,0)!=0)return 23;
 char f[100],buf[256];snprintf(f,sizeof f,"/proc/%d/cmdline",pid);
 if(!load(f,buf,sizeof buf))return 24;
 int pf=syscall(SYS_pidfd_open,target,0);if(pf<0)return 25;
 struct pollfd p={.fd=pf,.events=POLLIN};
 ns start=tick(),due=start+(180+delay)*1000000LL,ready=0;
 snprintf(f,sizeof f,"/proc/%d/task",pid);DIR *dir=opendir(f);if(!dir)return 26;
 usleep((delay+105)*1000);
 while(tick()<due+6200000000LL && (!ready||tick()<ready+210000000LL)){
  if(!ready && poll(&p,1,0)>0)ready=tick();
  rewinddir(dir);struct dirent *de;
  while((de=readdir(dir))){int tid=atoi(de->d_name);if(tid>0&&tid!=pid)sample(pid,tid);}
  usleep(850);
 }
 closedir(dir);close(pf);
 printf("# watch %d target %d pidfd_ready_ns %lld\n",pid,target,ready);
 puts("start end tid state cpu oncpu wait times call wchan fd size protocol");
 for(int i=0;i<nr;i++){
  struct row *e=rows+i;
  printf("%lld %lld %d %c %d %lld %lld %lu %d %s %d %ld %d\n",e->start,e->end,e->tid,e->state,e->core,e->cpu,e->wait,e->cnt,e->call,e->w[0]?e->w:"-",e->fd,e->n,e->protocol);
 }
 return nr && ready ? 0:27;
}
