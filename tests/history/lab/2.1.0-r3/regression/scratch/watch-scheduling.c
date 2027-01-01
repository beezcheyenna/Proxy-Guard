#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <poll.h>
typedef long long ns;
static ns now(void) {
 struct timespec ts;
 if(clock_gettime(CLOCK_MONOTONIC,&ts)) exit(5);
 return (ns)ts.tv_sec*1000000000LL+ts.tv_nsec;
}
static int get(int dir,const char *key,char *buf,int cap){
 int fd=openat(dir,key,O_RDONLY|O_CLOEXEC);
 if(fd<0)return 0;
 int n=read(fd,buf,cap-1);close(fd);if(n<=0)return 0;
 buf[n]=0;return n;
}
struct waitinfo { ns when; int pid, call; char name[64],location[96]; };
static struct waitinfo waited[1600];
static int cursor;
static ns previous;
static void sched_sample(int main_pid){
 ns mark=now();
 if(mark-previous<1500000||cursor>=1600)return;
 previous=mark;
 DIR *dir=opendir("/proc");
 if(!dir)return;
 struct dirent *e;
 while((e=readdir(dir))&&cursor<1600) {
  int pid=atoi(e->d_name);if(pid<=1||pid==main_pid) continue;
  int fd=openat(dirfd(dir),e->d_name,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
  if(fd<0)continue;
  struct waitinfo *a=&waited[cursor];char b[512];
  if(get(fd,"stat",b,sizeof b)) {
   char *q=strrchr(b,')');
   if(q&&q[1]&&q[2]=='D'&&get(fd,"comm",a->name,sizeof a->name)){
    a->when=now();a->pid=pid;
    a->name[strcspn(a->name,"\t\r\n")]=0;
    a->call=get(fd,"syscall",b,sizeof b)?atoi(b):-9;
    if(!get(fd,"wchan",a->location,sizeof a->location))strcpy(a->location,"-");
    a->location[strcspn(a->location,"\r\n\t")]=0;
    cursor++;
   }
  }
  close(fd);
 }
 closedir(dir);
}
static void report_sched(int target){
 char out[128];snprintf(out,sizeof out,"/mnt/out/blocked-%d.tsv",target);
 FILE *f=fopen(out,"wx");if(!f)return;
 fprintf(f,"time\tpid\tcomm\tcall\twait\n");
 for(int i=0;i<cursor;i++){struct waitinfo *a=&waited[i];fprintf(f,"%lld\t%d\t%s\t%d\t%s\n",a->when,a->pid,a->name,a->call,a->location);}
 fclose(f);
}

struct sample {ns start, end, oncpu, waiting, times;int tid, cpu, call;char state;char wchan[64];};
static struct sample all[20000];
int main(int argc,char **argv){
 if(argc!=4||access("/etc/pgvm-fixture",F_OK)||access("/.proxy-guard-test-root",F_OK))return 1;
 int pid=atoi(argv[1]), target=atoi(argv[2]), delay=atoi(argv[3]);
 if(pid<=10||target<=10||delay<0||delay>1100)return 2;
 char base[128],buf[1024];
 snprintf(base,sizeof(base),"/proc/%d/task",pid);
 int pf=syscall(SYS_pidfd_open,target,0);if(pf<0)return 3;
 struct pollfd p={.fd=pf,.events=POLLIN};
 ns t0=now(),pidread=0;
 usleep((delay+147)*1000);
 int used=0;
 while(now()-t0<(delay+600)*1000000LL&&(!pidread||now()-pidread<150000000LL)&&used<19990) {
   if(!pidread&&poll(&p,1,0)>0)pidread=now();
   DIR *dir=opendir(base);if(!dir)break;
   struct dirent *c;
   while((c=readdir(dir)) && used<19990){
    int tid=atoi(c->d_name);if(tid<=1)continue;
    struct sample *r=&all[used];
    r->start=now();r->tid=tid;r->cpu=-1;r->call=-9;
    int d=openat(dirfd(dir),c->d_name,O_RDONLY|O_DIRECTORY|O_CLOEXEC);if(d<0)continue;
    if(!get(d,"stat",buf,sizeof buf)){close(d);continue;}
    char *q=strrchr(buf,')');if(!q||!q[2]){close(d);continue;}q+=2;r->state=*q;
    for(int k=3;k<39&&q;k++){q=strchr(q,' ');if(q)q++;}
    if(q)r->cpu=atoi(q);
    if(get(d,"schedstat",buf,sizeof buf))sscanf(buf,"%lld %lld %lld",&r->oncpu,&r->waiting,&r->times);
    if(get(d,"syscall",buf,sizeof buf)&&buf[0]!='r')r->call=atoi(buf);
    if(!get(d,"wchan",r->wchan,sizeof r->wchan))strcpy(r->wchan,"-");
    r->wchan[strcspn(r->wchan,"\r\n ")]=0;
    close(d);r->end=now();used++;
    if(tid!=pid && r->state=='D' && r->call==44) sched_sample(pid);
   }
   closedir(dir);
   struct timespec w={.tv_nsec=270000};nanosleep(&w,NULL);
 }
 printf("# watch %d target %d pidfd_ready_ns %lld\n",pid,target,pidread);
 puts("start end tid state cpu oncpu wait times call wchan");
 for(int j=0;j<used;j++){struct sample *a=&all[j];
 printf("%lld %lld %d %c %d %lld %lld %lld %d %s\n",a->start,a->end,a->tid,a->state,a->cpu,a->oncpu,a->waiting,a->times,a->call,a->wchan);}
 report_sched(target); return !used;
}
