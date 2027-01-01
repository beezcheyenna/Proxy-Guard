if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

def transition4():
 guard(fast_wait_seconds=15,fast_stable_seconds=60)
 assert gate('enabled','allowing',expected,130).get('enforcement')=='allowing'
 normal('normal-before',145)
 def mark(what):
  event('case:'+what,wall=time.time())
 def visit(n,delay):
  mark('surf-'+str(n));run(*LAN,'python3','-Bu','/mnt/qa/guest/activity.py',str(delay),str(n),'visit-'+str(n),t=delay+15)
 def phase(label,state,paths,timeout):
  s=wait_state(state,timeout)
  mark(label);report(label+'.state',s.get('enforcement'),state)
  snapshot(label)
  for n in range(2):
   report(label+'.traffic'+str(n),sample(label+str(n)),paths)
 event('natural:start',wall=time.time())
 t=start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','watch','580'],O/'sender.log')
 try:
  visit(24,21)
  mark('stop-start');run('/etc/init.d/'+app,'stop',t=150)
  mark('stopped');phase('blocked','blocked',['silent']*4,45);time.sleep(13)
  mark('start-start');run('/etc/init.d/'+app,'start',t=180)
  mark('started');phase('recovered','allowing',expected,130)
  visit(61,19)
  mark('reload');run('/etc/init.d/firewall','reload',t=120)
  mark('reloaded');time.sleep(3);phase('after-reload','allowing',expected,142)
  time.sleep(8);visit(92,25)
  mark('check-fault');flag('fail')
  phase('blocked-fault','blocked',['silent']*4,55);time.sleep(10)
  mark('clear-fault');flag('')
  phase('recovered-fault','allowing',expected,139);time.sleep(9)
  event('natural:end',wall=time.time())
 finally:
  (D/'stop').touch();t.wait(timeout=11)

