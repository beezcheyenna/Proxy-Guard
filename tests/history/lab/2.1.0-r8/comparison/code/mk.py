if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
s=P('code/cross.c').read_text()
s=s.replace('static pthread_t worker_thread;','''static pthread_t worker_thread;
static ns cost,runwait;
static ns cpu_now(void) {
 struct timespec a; OK(!clock_gettime(CLOCK_THREAD_CPUTIME_ID,&a));
 return (ns)a.tv_sec*1000000000LL+a.tv_nsec;
}
static ns queued(void){
 FILE *f=fopen("/proc/thread-self/schedstat","r");OK(f);ns spent=0,q=0;
 OK(fscanf(f,"%lld %lld",&spent,&q)==2);OK(!fclose(f));return q;
}''')
s=s.replace('hand(pstage);','ns wait0=queued();hand(pstage);')
s=s.replace('if(mode!=0)OK(pg_tick_permit','OK(pg_tick_permit')
s=s.replace('if(mode==2||mode==3){','''if(mode<2)usleep(120000);
 {''').replace('mode==2?&wr.fd:&query','(mode%2==0)?&wr.fd:&query')
s=s.replace('closebegin=time_ns();OK(!close(*f));closeend=time_ns();*f=-1;','''ns cpu0=cpu_now();
  closebegin=time_ns();OK(!close(*f));closeend=time_ns();*f=-1;
  cost=cpu_now()-cpu0;runwait=queued()-wait0;''')
s=s.replace('close_end\\n%d %lld %lld %lld %lld\\n",mode,prepstart,prepend,closebegin,closeend);','close_end close_cpu wake_wait\\n%d %lld %lld %lld %lld %lld %lld\\n",mode,prepstart,prepend,closebegin,closeend,cost,runwait);')
assert 'wake_wait' in s
P('code/shift.c').write_text(s)
