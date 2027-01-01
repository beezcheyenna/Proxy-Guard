if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

def clock_ns(pid):
 return time.clock_gettime_ns(((~pid)<<3)|2)
def cpu_check(pid,label):
 w=int(P('/var/run/proxy-guard/fast_watch.pid').read_text())
 wd=P('/proc')/str(w)
 def ticks():
  t=(wd/'stat').read_text().rsplit(')',1)[1].split()
  return int(t[11])+int(t[12]),int(t[19])
 before=fast()
 assert not before['holding']
 init=ticks()
 start=time.monotonic_ns()
 cpu=clock_ns(w)
 samples=[]
 for i in range(401):
  x=fast();now=time.monotonic_ns()
  vals={}
  for task in (wd/'task').iterdir():
   if task.name==str(w):continue
   try:vals[task.name]=int((task/'schedstat').read_text().split()[0])
   except (OSError,ValueError,IndexError):pass
  samples.append(dict(t=now,tids=vals,trip=x.get('trip'),holding=x.get('holding'),watch=x.get('pid_watch')))
  if i<400:time.sleep(max(0,(start+(i+1)*100000000-time.monotonic_ns())*1e-9))
 total=clock_ns(w)-cpu
 span=time.monotonic_ns()-start
 last=ticks()
 assert last[1]==init[1] and int(P('/var/run/proxy-guard/fast_watch.pid').read_text())==w
 gate='br-lan' in run('nft','list','set','inet','proxy_guard','service_ifaces')
 stable=sum(not r['holding'] and r['trip']==before['trip'] for r in samples)
 peak={}
 for x in samples:
  for k,v in x['tids'].items():peak[k]=max(peak.get(k,0),v)
 for k,v in samples[0]['tids'].items():peak[k]-=v
 (O/'cpu-series.json').write_text(json.dumps(samples))
 a=dict(label=label,watcher=w,core=pid,span_ns=span,cpu_ns=total,ticks=last[0]-init[0],percent=100*total/span,thread_observed_percent=100*sum(peak.values())/span,workers=len(peak),stable=stable,samples=len(samples),watch=before['pid_watch'],gate=gate)
 write('overhead',**a)
 print('CPU RESULTS',a,flush=True)
 assert gate and stable==len(samples)
def main():
 assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
 panel,app=begin()
 bench_net()
 pid,mids,ids=describe();initial=procstat(pid)
 assert pid in ids
 if options[2]=='candidate':
  watch=fast()['pid_watch']
  assert watch['exit_flags']>0 and (watch['tunnels']==1 if scene=='tun' else watch['tunnels']==0),watch
 cpu_check(pid,options[2])
 if options[2]!='candidate' or scene!='tun':return
 assert app=='nikki' and any('iff:\tnikki' in f.read_text() for f in P('/proc/%d/fdinfo'%pid).iterdir())
 s=fast();initial_trip=s['trip']
 assert ':tun:nikki:' in str(s['identities'])
 run('ip','link','add','pg5test','type','veth','peer','name','pg5peer')
 run('ip','link','set','dev','pg5test','up')
 run('ip','link','set','dev','pg5test','down')
 run('ip','link','del','pg5test')
 time.sleep(1.2)
 s=fast()
 assert not s['holding'] and s['trip']==initial_trip and 'br-lan' in run('nft','list','set','inet','proxy_guard','service_ifaces')
 write('link-test',action='foreign',before=initial_trip,after=s['trip'],gate=True)
 out=sp.run(['/mnt/qa/guest/cut-link',str(pid),'280'],capture_output=True,text=True,timeout=14)
 (O/'link-timings.json').write_text(out.stdout)
 print('LINK',out.returncode,out.stderr[-160:],out.stdout[:235],flush=True)
 assert out.returncode==0
 assert procstat(pid)==initial
 for i in range(100):
  s=fast()
  if s.get('holding') and s.get('trip',0)>initial_trip:break
  time.sleep(.03)
 gate='br-lan' in run('nft','list','set','inet','proxy_guard','service_ifaces')
 write('link-test',action='down',pid=pid,gate=gate,trip=s.get('trip'),holding=s.get('holding'),cause=s.get('lease_write'),event=s.get('last_tunnel_down'),active=procstat(pid)==initial)
 assert not gate and s.get('holding') and s.get('trip',0)>initial_trip and s.get('last_tunnel_down'),s.get('lease_write')
 time.sleep(6.6)
 assert procstat(pid)==initial
 assert 'br-lan' not in run('nft','list','set','inet','proxy_guard','service_ifaces')
 run('ip','link','set','dev','nikki','up')
 a=wait_state('allowing',75)
 write('link-test',action='restored',state=a.get('enforcement'),holding=fast().get('holding'),pid=pid,same=procstat(pid)==initial)
 assert a.get('enforcement')=='allowing' and not fast().get('holding')
 print('PASS active proxy, TUN down, no unrelated event, revalidated and restored')
try:main()
finally:diagnostics()
