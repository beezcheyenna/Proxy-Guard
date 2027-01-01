if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from lab import *
import collections
Q=O/'queue'
planfile=Q/'plan.json'
def make():
 todo=[]
 def add(fw,t,c='pwx',mode='public'):
  job=[fw,t,c,mode]
  if job not in todo:todo.append(job)
 for fw,t in [('ow25','heartbeat_api'),('ow24','setup'),('im25','discovery'),('ow25','steady_state'),('ow24','fault_lifecycle'),('is24','cold_prepare'),('ow24','upgrade'),('ow25','upgrade'),('ow25','standard_install')]:add(fw,t)
 for fw,c in zip(FW,['pwx','pwxr','p2x','hpr','ocr','nkr']):add(fw,'client_pair',c)
 add('im24','client_pair','pws')
 add('ow24','cold_prepare','pwx','web')
 for fw,t in [('ow24','log_gap'),('ow25','schedule_client'),('ow24','active_uninstall'),('ow25','diagnostics_save_continuity'),('im25','tls_policy'),('is24','upgrade'),('is25','upgrade')]:add(fw,t)
 for fw,c in zip(FW,['oct','hpt','nkt','pwsr','p2s','pwxr']):add(fw,'client_pair',c)
 for i,t in enumerate(['schedule_traffic','scope_matrix','topology','overview_runtime','policy_generation','diagnostic_binding','monitor_resume','exit_fallback','fast_watch_fault','pending_probe_policy','set_expiry_precision','profile_cache','procd_budget','clock_fault']):add(FW[i%4],t)
 for fw in FW:
  for t in ['upgrade','standard_install','setup','discovery']:add(fw,t)
 for fw in ['is24','im25']:add(fw,'heartbeat_api')
 for i,c in enumerate(['pwx','p2x','nkr','ocr','hpr','pwxr','pws','p2s','nkt','oct','hpt','pwsr']):
  for j in range(len(FW)):add(FW[(i+j)%len(FW)],'client_pair',c)
 save(planfile,todo)
def key(r):
 return (r['fw'],r['test'],r.get('combo') or 'pwx',r.get('mode','public'))
def main():
 lock=(Q/'queue.lock').open('a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 (Q/'queue.pid').write_text(str(os.getpid())+'\n')
 if not planfile.exists():make()
 processes={}
 while True:
  for pid,proc in list(processes.items()):
   if proc.poll()!=None:del processes[pid]
  todo=[tuple(x) for x in json.loads(planfile.read_text())]
  results={};attempts=collections.Counter();active=0;rec={}
  for f in sorted((O/'runs').glob('*/manifest.json')):
   r=json.loads(f.read_text())
   if not r.get('test'):continue
   k=key(r)
   if r.get('failure_phase')=='boot' and 'T2045' in r['id']:continue
   if k in rec and rec[k]['created']>r['created']:continue
   rec[k]=r
   if r.get('stopped'):
    attempts[k]+=1
    results[k]='pass' if r['ok'] and not r.get('export_error') and r.get('powered_off') else 'review'
   else:active+=1;results[k]='running'
  for_cold=[]
  for k in list(todo):
   if k[1]=='cold_prepare' and results.get(k)=='pass':
    z=(k[0],'cold_acceptance',k[2],k[3])
    if z not in todo:for_cold.append(z)
  todo=for_cold+todo
  pending=[k for k in todo if k not in results]
  summary=collections.Counter(results.get(k,'pending') for k in todo)
  save(Q/'progress.json',dict(utc=now(),count=len(todo),status=summary,items=[dict(case=k,state=results.get(k,'pending'),id=rec.get(k,{}).get('id')) for k in todo]))
  if not pending and not active:break
  if pending and not (Q/'pause').exists() and active<int((Q/'cap').read_text()) and shutil.disk_usage(V).free>40*2**30 and os.getloadavg()[0]<32 and int(open('/proc/meminfo').read().split('MemAvailable:')[1].split()[0])>8000000:
   k=pending[0];argv=['python3','-B','-u','bin/case.py',*k]
   if k[1]=='cold_acceptance':argv=['python3','-B','-u','bin/cold.py',rec[(k[0],'cold_prepare',k[2],k[3])]['id']]
   log=Q/(now()+'-'+'-'.join(k)+'-'+secrets.token_hex(2)+'.log')
   with log.open('wb') as fp:
    x=sp.Popen(argv,stdin=sp.DEVNULL,stdout=fp,stderr=fp,start_new_session=True)
    processes[x.pid]=x
   print(now(),k,x.pid,flush=True)
   time.sleep(4)
   if x.poll()!=None and x.returncode!=0:
    print('early exit',log,flush=True);time.sleep(23)
  else:time.sleep(6)
if __name__=='__main__':main()
