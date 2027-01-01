#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
#define _GNU_SOURCE
#include <time.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <dirent.h>
#include <poll.h>
#include <assert.h>
typedef long long ns;
static ns stamp(void) { struct timespec t; assert(!clock_gettime(CLOCK_MONOTONIC,&t)); return (ns)t.tv_sec*1000000000LL+t.tv_nsec; }
static int textat(int folder,const char *name,char *buf,int n){
 int fd=openat(folder,name,O_RDONLY|O_CLOEXEC);
 if(fd<0)return 0;
 int r=read(fd,buf,n-1);close(fd);
 if(r<=0)return 0;
 buf[r]=0;return r;
}
struct line {ns t,t1;int tid,cpu;unsigned long flags;char state;char loc[68];};
static struct line lines[44000];
static int pos=0;
static char stacks[6][2100];static int nstack;static ns ts[6];static int ids[6];
static void tasks(int tgid,int heavy) {
 char path[100],buf[2048];
 snprintf(path,sizeof(path),"/proc/%d/task",tgid);
 DIR *dir=opendir(path);
 if(!dir)return;
 struct dirent *e;
 while((e=readdir(dir))&&pos<44000) {
   int tid=atoi(e->d_name);if(!tid)continue;
   int folder=openat(dirfd(dir),e->d_name,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
   if(folder<0)continue;
   struct line *r=&lines[pos];r->tid=tid;r->t=stamp();r->cpu=-1;
   if(!textat(folder,"stat",buf,sizeof(buf))){close(folder);continue;}
   char *p=strrchr(buf,')');if(!p){close(folder);continue;}
   char *end=NULL,*z=strtok_r(p+2," ",&end);int idx=3;
   while(z){
    if(idx==3)r->state=z[0];else if(idx==9)r->flags=strtoul(z,NULL,10);
    if(idx==39){r->cpu=atoi(z);break;}
    idx++;z=strtok_r(NULL," ",&end);
   }
   r->t1=stamp();
   if((r->flags&4U)||r->state=='D'||heavy){
    if(textat(folder,"wchan",r->loc,sizeof(r->loc)))r->loc[strcspn(r->loc," \t\r\n")]=0;
    if((r->flags&4U) && r->state=='D' && nstack<6 && (!nstack||r->t-ts[nstack-1]>9000000)) {
     ts[nstack]=r->t;ids[nstack]=tid;
     if(!textat(folder,"stack",stacks[nstack],sizeof(stacks[nstack])))strcpy(stacks[nstack],"unavailable");
     nstack++;
    }
   }
   close(folder);pos++;
 }
 closedir(dir);
}
int main(int argc,char **argv){
 assert(!access("/etc/pgvm-fixture",F_OK)&&!access("/.proxy-guard-test-root",F_OK));
 assert(argc==3);int pid=atoi(argv[1]),ms=atoi(argv[2]);assert(pid>10&&ms>=0&&ms<2000);
 struct pollfd p={.fd=syscall(SYS_pidfd_open,pid,0),.events=POLLIN};assert(p.fd>=0);
 ns t=stamp(),last=0,observed=0;
 tasks(pid,0);puts("READY");fflush(stdout);
 ns arm=t+(ms+180-42)*1000000LL;
 ns self0=stamp();struct timespec cpu0,cpu1;clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&cpu0);
 for(;;){
  ns mark=stamp();
  if(mark-t>4500000000LL)break;
  if(poll(&p,1,0)>0){observed=stamp();break;}
  last=mark;
  if(mark>arm)tasks(pid,0);
  struct timespec sl={0,mark>arm?430000:2400000};
  nanosleep(&sl,NULL);
 }
 clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&cpu1);
 ns cpu=(cpu1.tv_sec-cpu0.tv_sec)*1000000000LL+cpu1.tv_nsec-cpu0.tv_nsec;
 printf("# %d %lld %lld %lld %lld %d\n",pid,self0,last,observed,cpu,pos);
 puts("begin end tid state flags cpu wchan");
 for(int i=0;i<pos;i++) {struct line *r=&lines[i];printf("%lld %lld %d %c %lu %d %s\n",r->t,r->t1,r->tid,r->state,r->flags,r->cpu,r->loc[0]?r->loc:"-");}
 for(int j=0;j<nstack;j++)fprintf(stderr,"# %lld %d\n%s\n",ts[j],ids[j],stacks[j]);
 return !observed||pos>=44000;
}
