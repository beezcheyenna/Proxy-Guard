if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from netlab import *
import signal,concurrent.futures as cf,traceback
import meter
cfg=P('/etc/config/proxy_guard');inside=P('/var/run/proxy-guard');pending=P('/etc/proxy-guard/setup/pending.json')
watch=P('/usr/lib/proxy-guard/setup-watch.uc')
control=inside/'control-generation';queued=inside/'setup-apply-request';receipt=inside/'setup-apply-request.running'
main='/etc/init.d/proxy-guard';helper=main+'-setup'
def check(key,seen,want=True,detail=''):
 write('checks',key=key,seen=seen,want=want,result='ok' if seen==want else 'review',note=detail)
 print(key,seen,want,flush=True)
def clean(path,default=''):
 try:return path.read_text().strip()
 except:return default
def read(path):
 try:return json.loads(path.read_text())
 except:return {}
def wait(fn,deadline=9,step=.12):
 end=clock()+deadline
 while clock()<end:
  if fn():return True
  time.sleep(step)
 return bool(fn())
def execute(*args,timeout=50):
 t=clock();p=sp.run(list(map(str,args)),text=True,stdout=sp.PIPE,stderr=sp.STDOUT,timeout=timeout)
 write('commands',what=list(map(str,args[:2])),start=t,rc=p.returncode,output=p.stdout[-170:]if args[0]!='ubus' else '')
 return p.returncode
def rpc(name):
 try:return json.loads(run('ubus','-t','14','call','proxy_guard',name,'{}',t=20))
 except Exception as e:return {'failed':str(type(e))}
def proc(n):
 a=json.loads(run('ubus','-t','8','call','service','list',json.dumps({'name':n}),t=10))
 return {k:v.get('pid')for k,v in a.get(n,{}).get('instances',{}).items()if v.get('running')}
def snap(stage):
 cmds=proc('proxy-guard');helper_pid=proc('proxy-guard-setup');s=rpc('status')
 write('state7',stage=stage,service=cmds,setup=helper_pid,version=s.get('version'),active=s.get('enabled'),phase=s.get('phase'),mode=s.get('mode'),queued=queued.exists(),receipt=receipt.exists(),stopped=(inside/'stopped').exists(),generation=clean(control,'initial'),port=run('uci','get','proxy_guard.main.socks_port'),config=hashlib.sha256(cfg.read_bytes()).hexdigest())
 return cmds
def apply():
 t=clock();reply=rpc('apply')
 view={k:v for k,v in reply.items()if k in ('queued','ok','confirmation_required','error','failed','phase')}
 write('apply7',start=t,reply=view)
 return view
def trial():
 # App-level queue and real procd service, inside this clean guest only.
 snap('fresh')
 for service in (helper,main):execute(service,'stop')
 wait(lambda:not proc('proxy-guard')and not proc('proxy-guard-setup'))
 check('dispatch.stopped-at-start',not snap('stopped'))
 uci({'main.socks_port':'1073'},'proxy_guard')
 result=apply()
 check('dispatch.real-queued',result.get('queued'))
 check('dispatch.saved-request',queued.is_file()and clean(queued)==clean(control,'initial'))
 assert queued.is_file()
 # Native handoff after the receipt has been renamed. No product files replaced.
 saved=clean(queued)
 lockfiles=[x.name for x in P('/var/lock').glob('*proxy*')]
 write('handoff',step='before',lockfiles=lockfiles)
 lock=P('/var/lock/procd_proxy-guard.lock')
 if lock.is_file():
  helperproc=start(['ucode','/mnt/qa/guest/lock7.uc'],O/'locklog')
  try:
   if wait(lambda:(D/'ready').exists(),6):
    p=start(['ucode',watch,'dispatch'],O/'hlog')
    if wait(lambda:receipt.is_file(),2,.01)and p.poll()==None:
     os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=4)
     write('handoff',step='interrupted',pid=p.pid,code=p.returncode,retained=receipt.exists())
    else:p.wait(timeout=12)
  finally:
   (D/'release').touch();helperproc.wait(timeout=11)
 if queued.exists()and not receipt.exists():
  queued.rename(receipt);write('handoff',step='placed-equivalent-receipt')
 if not receipt.exists():
  execute(main,'stop');apply()
  if queued.exists():queued.rename(receipt)
  saved=clean(receipt);write('handoff',step='placed-second-equivalent-receipt')
 check('dispatch.receipt',receipt.is_file()and clean(receipt)==saved)
 snap('pending')
 check('dispatch.restart-rc',execute(helper,'start'),0)
 resumed=wait(lambda:not receipt.exists()and not queued.exists()and 'instance1'in proc('proxy-guard'),30,.34)
 check('dispatch.resumed',resumed)
 check('dispatch.applied-port',run('uci','get','proxy_guard.main.socks_port'),'1073');snap('recovered')
 execute(helper,'stop');wait(lambda:not proc('proxy-guard-setup'))
 have=[]
 for port in (1101,1102,1103):
  uci({'main.socks_port':str(port)},'proxy_guard');have.append(apply().get('ok'))
 check('dispatch.consecutive',have,[True]*3)
 with cf.ThreadPoolExecutor(3)as pool:
  replies=list(pool.map(lambda _:apply(),range(3)))
 check('dispatch.parallel-accepted',any(e.get('ok')for e in replies),True,str(replies)[:230])
 check('dispatch.latest-queued',queued.exists()and clean(queued)==clean(control,'initial'))
 execute(helper,'start')
 check('dispatch.drain',wait(lambda:not queued.exists()and not receipt.exists(),22))
 check('dispatch.latest-confirmed',wait(lambda:clean(P('/etc/proxy-guard/setup/confirmed'))==clean(cfg)),True)
 check('dispatch.last-port',run('uci','get','proxy_guard.main.socks_port'),'1103')
 snap('latest')
 execute(helper,'stop');wait(lambda:not proc('proxy-guard-setup'))
 result=apply();previous=clean(control,'initial')
 check('dispatch.before-explicit-stop',result.get('queued')and queued.is_file())
 if queued.exists():queued.rename(receipt)
 check('dispatch.explicit-stop',execute(main,'stop'),0)
 check('dispatch.generation-changed',clean(control)!=previous)
 snap('manually-stopped')
 execute(helper,'start')
 check('dispatch.old-receipt-settled',wait(lambda:not receipt.exists()and not queued.exists(),18))
 alive=[]
 for n in range(8):
  time.sleep(.85);alive.append(len(proc('proxy-guard')))
 check('dispatch.old-request-keeps-off',max(alive),0)
 check('dispatch.stop-marker',(inside/'stopped').exists())
 snap('end')
def returncode():
 # Separate state directory and local exit-code fixture; installed service remains untouched.
 base=D/'rc-fixture';base.mkdir()
 req=base/'req';calls=base/'calls';reply=base/'reply';entry=base/'init';script=base/'watch.uc'
 code=watch.read_text().replace(str(queued),str(req)).replace('/etc/init.d/proxy-guard',str(entry))
 assert str(req)in code and str(entry)in code
 script.write_text(code)
 entry.write_text('#!/bin/sh\ncd '+str(base)+' || exit 66\nn=$(wc -l <calls); echo "$@" >>calls\nk=$(($(cat calls|wc -l)))\nrc=$(sed -n "$k p" reply)\nif test "$2" = "supersede"; then echo "new-request" >req;fi\nexit "${rc:-1}"\n'.replace('\\u0024','$'))
 entry.chmod(0o700)
 for key,out,want in [('busy',[75,75,75,0],3),('once',[75,0],2),('twice',[75,75,0],3),('error',[1,0],1),('ok',[0],1),('supersede',[75,75,75],1)]:
  calls.write_text('');reply.write_text(''.join(str(o)+'\n'for o in out));req.write_text(key+'\n')
  startt=clock();rc=execute('ucode',script,'dispatch')
  res=calls.read_text().splitlines()
  write('fixture7',key=key,elapsed=clock()-startt,calls=res,rc=rc,queued=clean(req))
  check('fixture.attempts.'+key,len(res),want)
  check('fixture.receipt-cleared.'+key,not(base/'req.running').exists())
  if key=='supersede':
   check('fixture.new-retained',clean(req),'new-request')
   execute('ucode',script,'dispatch');check('fixture.new-ran',calls.read_text().splitlines()[-1],'apply_config new-request')
if __name__=='__main__':
 assert P('/etc/pgvm-fixture').exists()and P('/.proxy-guard-test-root').exists()and not run('ip','route','show','default')
 stop=threading.Event();th=threading.Thread(target=meter.sample,args=(stop,),daemon=True);th.start()
 try:
  event('begin',wall=time.time());trial();returncode();event('finished',wall=time.time())
 finally:
  stop.set();th.join(3)
  (O/'service.log').write_text(run('logread','-e','proxy.guard|procd',strict=False)[-10500:])

