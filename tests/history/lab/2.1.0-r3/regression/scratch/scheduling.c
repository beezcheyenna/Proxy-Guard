#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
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
