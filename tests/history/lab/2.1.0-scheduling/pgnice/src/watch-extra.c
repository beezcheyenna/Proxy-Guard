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
static struct row rows[4096];static int nr=0;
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
#include <limits.h>
static FILE *notes;
static void dumpstate(int pid,int tid,ns when,char state,int call,long value,const char*comm){
 fprintf(notes,"T %lld %d %d %c %d %ld %s\n",when,pid,tid,state,call,value,comm);
}
static void blocked_tasks(ns seen){
 char path[240],line[1024],ptr[256];ns begin=tick();int total=0,bad=0;
 DIR *p=opendir("/proc");if(!p)return;struct dirent *d;
 while((d=readdir(p))){
  int pid=atoi(d->d_name);if(pid<1)continue;
  snprintf(path,sizeof path,"/proc/%d/task",pid);DIR*tree=opendir(path);if(!tree)continue;
  struct dirent *e;while((e=readdir(tree))){
   int tid=atoi(e->d_name);if(tid<1)continue;
   snprintf(path,sizeof path,"/proc/%d/task/%d/stat",pid,tid);
   if(!load(path,line,sizeof line)){bad++;continue;}
   total++;char *s=strchr(line,'('),*t=strrchr(line,')');if(!s||!t||t<=s)continue;
   char state=t[2];*t=0;
   if(state!='D')continue;
   snprintf(path,sizeof path,"/proc/%d/task/%d/syscall",pid,tid);
   int call=-1;unsigned long arg=0;
   if(load(path,ptr,sizeof ptr))sscanf(ptr,"%d %lx",&call,&arg);
   dumpstate(pid,tid,tick(),state,call,(call==SYS_close||call==SYS_sendto)?(long)arg:-1,s+1);
  }
  closedir(tree);
 }
 closedir(p);fprintf(notes,"S %lld %lld %lld %d %d\n",seen,begin,tick(),total,bad);
}
static void snapshot_sockets(void){
 FILE *f=fopen("/proc/net/netlink","r");if(!f)return;
 char line[1024],path[220],txt[256],name[128];
 unsigned long sockets[160],ports[160],nr=0;ns start=tick();
 while(fgets(line,sizeof line,f)){
  unsigned long proto=0,port=0,inode=0;
  if(sscanf(line,"%*s %lu %lu %*s %*s %*s %*s %*s %*s %lu",&proto,&port,&inode)!=3||proto!=12||port==0||nr>=160)continue;
  sockets[nr]=inode;ports[nr++]=port;
 }
 fclose(f);
 DIR*p=opendir("/proc");if(!p)return;struct dirent *d;
 while((d=readdir(p))){
  int pid=atoi(d->d_name);if(pid<=0)continue;
  snprintf(path,sizeof path,"/proc/%d/fd",pid);DIR *fs=opendir(path);if(!fs)continue;
  struct dirent*e;while((e=readdir(fs))){
   if(e->d_name[0]=='.')continue;
   int fd=atoi(e->d_name);unsigned long id;
   snprintf(path,sizeof path,"/proc/%d/fd/%d",pid,fd);int n=readlink(path,txt,sizeof(txt)-1);
   if(n<=0)continue;
   txt[n]=0;if(sscanf(txt,"socket:[%lu]",&id)!=1)continue;
   for(unsigned long j=0;j<nr;j++)if(sockets[j]==id){
    snprintf(path,sizeof path,"/proc/%d/comm",pid);if(!load(path,name,sizeof name))continue;
    name[strcspn(name,"\r\n")]=0;
    fprintf(notes,"F %lld %d %d %lu %lu %s\n",tick(),pid,fd,id,ports[j],name);
   }
  }
  closedir(fs);
 }
 closedir(p);fprintf(notes,"M %lld %lld %lu\n",start,tick(),nr);
}


static void sample(int pid,int tid){
 if(nr>=4096)return;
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
 static int snapshots=0;static ns last=0;
 if(e->state=='D' && e->call==SYS_sendto && snapshots<3 && e->start-last>7000000LL){
  last=e->start;snapshots++;blocked_tasks(last);
 }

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
 char dest[130];snprintf(dest,sizeof dest,"/mnt/out/waiters-%d.tsv",target);
 notes=fopen(dest,"w");if(!notes)return 31;
 snapshot_sockets();
 ns left=due-75000000LL-tick();
 if(left>0)usleep(left/1000);
 while(tick()<due+320000000LL){
  if(!ready && poll(&p,1,0)>0)ready=tick();
  rewinddir(dir);struct dirent *de;
  while((de=readdir(dir))){int tid=atoi(de->d_name);if(tid>0&&tid!=pid)sample(pid,tid);}
  usleep(490);
 }
 closedir(dir);close(pf);fclose(notes);
 printf("# watch %d target %d pidfd_ready_ns %lld\n",pid,target,ready);
 puts("start end tid state cpu oncpu wait times call wchan fd size protocol");
 for(int i=0;i<nr;i++){
  struct row *e=rows+i;
  printf("%lld %lld %d %c %d %lld %lld %lu %d %s %d %ld %d\n",e->start,e->end,e->tid,e->state,e->core,e->cpu,e->wait,e->cnt,e->call,e->w[0]?e->w:"-",e->fd,e->n,e->protocol);
 }
 return nr && ready ? 0:27;
}
