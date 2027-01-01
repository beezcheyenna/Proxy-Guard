#ifndef PG_HISTORY_DISCONNECTED
#error "Isolated historical fixture required"
#endif
// Standalone lifecycle checks. Only disposable children of this test.
#include "pidwatch.h"
#include <dirent.h>
#include <assert.h>
#include <signal.h>
#include <sys/wait.h>
static int descriptors(void) {
  int n=0;
  DIR *d=opendir("/proc/self/fd");assert(d);
  while(readdir(d)) n++;
  closedir(d);
  return n;
}
int main(void) {
  const char shell[]="/bin/sh\0/usr/share/passwall/monitor.sh";
  pw_script_pid(pw_script("passwall2"),getpid(),shell,sizeof(shell));
  assert(!pw_manager.pid);
  int fd0=descriptors(), maxfd=fd0;
  struct pg_proc me;
  assert(pg_process(getpid(),&me));
  char master[192];
  snprintf(master,sizeof(master),"/proc/%d/cmdline:%llu",getpid(),me.start);
  int parentFD=-1;
  for(int i=0;i<512;i++){
    int sync[2];assert(pipe(sync)==0);
    pid_t child=fork();assert(child>=0);
    if(!child) {
      close(sync[1]);
      char c;
      alarm(3);if(read(sync[0],&c,1)!=1)_exit(12);
      _exit(0);
    }
    close(sync[0]);
    struct pg_proc p;assert(pg_process(child,&p));
    char id[256];
    snprintf(id,sizeof(id),"/proc/%d:%llu:tcp:142,/proc/%d:%llu:udp:143",child,p.start,child,p.start);
    struct pw_id role=(struct pw_id){child,p.start};
    assert(!pw_sync("passwall",master,0));
    parentFD=pw_slots[0].fd;
    assert(parentFD>=0 && pw_count==1);
    if(i%2){
      pw_manager=role;
      assert(!pw_sync("passwall",master,master));assert(pw_count==1);
      pw_manager=role;
      assert(!pw_sync("passwall",master,master));
    } else {
      assert(!pw_sync("passwall",master,id));
      assert(!pw_sync("passwall",master,id));
    }
    assert(pw_count==2 && pw_slots[0].fd==parentFD);
    int nf=descriptors();if(nf>maxfd)maxfd=nf;
    assert(nf==fd0+3 && pw_error==0);
    assert(write(sync[1],"Q",1)==1);close(sync[1]);
    int status;
    if (i%4<2)assert(pw_poll(1000)==(i%2?PW_MANAGER:PW_CORE));
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    unsigned want=i%4<2?0:(i%2?PW_MANAGER:PW_CORE);
    assert(pw_sync("passwall",master,NULL)==want);
    assert(pw_count==1 && pw_slots[0].fd==parentFD && !pw_poll(0));
    assert(descriptors()==fd0+1);
    if(i%5==0){assert(!pw_sync(NULL,NULL,NULL) && descriptors()==fd0);}
  }
  assert(!pw_sync(NULL,NULL,NULL) && descriptors()==fd0);
  printf("PASS 512 normal exits, 256 cores and 256 managers, alternate reap timing, detach and dedup. FD start=%d peak=%d end=%d\n",fd0,maxfd,descriptors());
  return 0;
}
