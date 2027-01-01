if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

def focus_ab():
 # Only the disposable guest takes this shared lock. The tested package and its timers stay untouched.
 assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
 guard(fast_wait_seconds=15,fast_stable_seconds=60)
 s=gate('startup','allowing',expected,103)
 assert s.get('enforcement')=='allowing'
 normal('qualified',142)
 ready=D/'edge-ready';held=D/'edge-held';release=D/'edge-release';ready.touch()
 event('ping:stable',wall=time.time());event('natural:start',wall=time.time())
 sender=start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','watch','440'],O/'sender.log')
 def phase(label,sec,offset,span):
  event('window:begin',window=label,seconds=span,reader_s=sec,offset=offset,wall=time.time())
  h=None;page=None;beg=clock()
  if sec:
   for tag in [held,release]:
    if tag.exists():tag.unlink()
   h=start(['ucode','/mnt/qa/guest/read-fw4.uc','shared'],O/(label+'-reader.log'))
   until(lambda:held.exists()or h.poll()!=None,12,.015)
   assert held.exists() and h.poll()==None,'could not establish reader'
   beg=clock()
   write('pressure',stage='held',label=label,mode='shared',pid=h.pid,target=sec,wall=time.time(),detail=[v for v in P('/proc/locks').read_text().splitlines()if str(h.pid)in v.split()])
  try:
   if offset is not None:
    page=start(LAN+['python3','-Bu','/mnt/qa/guest/activity.py','7',str(offset),label],O/(label+'-visit.log'))
   if h:time.sleep(max(0,beg+sec-clock()))
  finally:
   if h:
    release.touch();rc=h.wait(timeout=4)
    write('pressure',stage='released',label=label,rc=rc,elapsed=clock()-beg,wall=time.time())
    assert rc==0
  if page:assert page.wait(timeout=22)==0
  time.sleep(max(0,beg+span-clock()))
  event('window:end',window=label,wall=time.time())
 try:
  for block in [('browse-only',0,10,17),('reader-only',4.95,None,17),('short',3.30,20,26),('near',3.85,30,26),('long-1',4.95,40,29),('long-2',4.95,50,29),('long-3',4.95,60,29),('browse-end',0,70,23)]:
   phase(*block)
  event('natural:end',wall=time.time())
 finally:
  (D/'stop').touch();sender.wait(timeout=13)
 report('sender.exit',sender.returncode,0)
 snapshot('after-sessions')
 q=rows('sent');seen={v['tag']for v in rows('arrivals')}
 report('path.probes',len(q)>100,True)
 report('path.missing',sum(r['tag']not in seen for g in q for r in g['probes']),0)
 report('path.visits',sum(v.get('code')!=204 for v in rows('visits')),0)
 report('path.ping',sum(not t.get('ok')for t in rows('ping')if t['target'].startswith('wan')and t['start']>=next(v['t']for v in rows('milestones')if v['step']=='natural:start')),0)
 report('path.processed',sum(v['op']in [12,14] and v['table']=='passwall' for v in rows('events'))>1,True)
 (O/'client-set.txt').write_text(run('nft','list','set','inet','passwall','psw_black',strict=False))

