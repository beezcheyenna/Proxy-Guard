if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

def isolate7():
 assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
 assert not run('ip','-n','labwan','route','show','default') and not run('ip','-n','labwan','-6','route','show','default')
 ipcheck='ipcase'in options; off='offcase'in options; fast='multi'in options
 if off:
  assert not rpc().get('enabled')
 else:
  args=dict(fast_wait_seconds=15,fast_stable_seconds=60)
  if 'nowatch' in options:args.update(passwall_watch=0)
  if ipcheck:args.update(exit_provider='text',exit_check=1,expected_exit4='9.9.9.9',timeout=2)
  guard(**args)
  assert gate('usable','allowing',expected,110).get('enforcement')=='allowing'
  normal('qualified',150)
 keys=['enabled','client_auto_ports','passwall_watch','passwall_log_watch','exit_provider','exit_check','fast_wait_seconds','fast_stable_seconds','public_hb_timeout','public_hb_interval']
 event('experiment:config',opts={i:run('uci','-q','get','proxy_guard.main.'+i,strict=False)for i in keys})
 def ctrl():
  return {f:hashlib.sha256(P(f).read_bytes()).hexdigest()for f in ['/etc/config/passwall','/etc/config/proxy_guard','/etc/config/firewall']if P(f).exists()}
 event('before',config=ctrl())
 worker=start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','watch','480'],O/'sender.log')
 finished=threading.Event()
 def sample7():
  while not finished.is_set():
   q=clock()
   try:
    s=rpc('status',{'live':True});e=s.get('exit_check')or{};h=s.get('heartbeat')or{};p=s.get('permit')or{}
    write('state7',query=q,state=s.get('enforcement'),why=s.get('reason'),codes=s.get('block_reasons'),permit=p.get('remaining_seconds'),confirmed=p.get('verified'),outcome=e.get('outcome'),mismatch=e.get('mismatch_pending'),beat=h.get('phase'),http=h.get('http_code'),inconclusive=h.get('inconclusive'),last_ok=h.get('last_success_uptime'),lease=h.get('lease_write'),fast=(s.get('fast_watch')or{}).get('phase'),check=s.get('passwall_path_pending'),error=s.get('passwall_path_error'),firewall=s.get('firewall_error'))
   except Exception as e:write('sample7err',what=type(e).__name__)
   finished.wait(max(.1,.73-(clock()-q)))
 th=threading.Thread(target=sample7,daemon=True);th.start()
 start7=clock()
 def phase(label,duration,action=None,offset=0,count=None):
  start0=clock()
  event('window:begin',window=label,action=action,seconds=duration,offset=offset)
  proc=None
  if action=='reload':
   event('fw4:begin',label=label)
   run('/etc/init.d/firewall','reload',t=38)
   event('fw4:end',label=label)
  if action=='browse':
   proc=start(LAN+['python3','-Bu','/mnt/qa/guest/activity.py',str(duration),str(offset),label],O/(label+'-activity.log'))
  if action in ('ip-both-timeout','ip-primary-timeout'):flag(action)
  if count:
   until(lambda:len([x for x in rows('https-begin')if x['host']=='4.ident.me' and x['flag']==action and x['t']>=start0])>=count,12*count+12,.075)
  else:time.sleep(max(0,start0+duration-clock()))
  if proc:report('activity.'+label,proc.wait(timeout=14),0)
  if action in ('ip-both-timeout','ip-primary-timeout'):flag('')
  event('window:end',window=label)
 event('natural:start',wall=time.time())
 try:
  phase('steady',10)
  if ipcheck:
   phase('primary-only',18,'ip-primary-timeout')
   phase('known-good',10)
   for lab,n in [('once-1',1),('once-2',1),('twice',2)]:
    phase(lab,0,'ip-both-timeout',count=n)
    phase('good-'+lab,13)
   for trial in ['A','B']:
    phase('sustained-'+trial,32,'ip-both-timeout')
    phase('recovered-'+trial,21)
  elif fast:
   for label,offset in [('fast-1',21),('fast-2',92),('fast-3',162)]:
    phase(label,16,'browse',offset)
    phase('pause-'+label,20)
  else:
   phase('only-dns',15,'browse',20)
   phase('idle',14)
   for seq in [1,2,3]:
    phase('reload-'+str(seq),36,'reload')
   phase('after-dns',18,'browse',58)
   phase('settle',13)
  event('natural:end',wall=time.time())
 finally:
  (D/'stop').touch();finished.set();th.join(8);worker.wait(timeout=12)
  report('sender.rc',worker.returncode,0)
  event('after',config=ctrl())
 report('capture.gaps',len(rows('sample7err')),0)
 report('steady.final',snapshot('finished').get('enforcement'),'off'if off else 'allowing')
 report('gateways.lost',sum(1 for p in rows('ping')if p['start']>=start7 and p['target'].startswith('gateway') and not p['ok']),0)

