if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
kit=P('scripts/transition7');shutil.copytree('scripts/baser',kit)
p=kit/'guest/suite.py';s=p.read_text()
old="   run('/etc/init.d/firewall','reload');event('fw4-reload')\n   gate('reloaded','allowing',expected,112)"
assert old in s
s=s.replace(old,"""   checktransition('reload')""")
old=" if scene=='exitext':\n  guard("
assert old in s
s=s.replace(old,""" if scene=='exitext'and 'observed'in options:
  guard(exit_provider='text',exit_check=1,expected_exit4='9.9.9.9',timeout=2,**basic)
  gate('initial','allowing',expected,89);normal('ordinary')
  checktransition('both-timeout')
  return
 if scene=='exitext':
  guard(""")
obs="""def checktransition(why):
 worker=start(LAN+['python3','-Bu','/mnt/qa/guest/wire.py','watch','320'],O/'sender.log')
 def capture(label,duration):
  start0=clock()
  while clock()-start0<duration:
   t0=clock()
   response=rpc('status',{'live':True});hb=response.get('heartbeat')or{}
   fw=response.get('fast_watch')or{};ex=response.get('exit_check')or{};pm=response.get('permit')or{}
   write('transitions7',label=label,began=t0,elapsed=t0-start0,mode=response.get('check_mode'),verdict=response.get('enforcement'),reason=response.get('reason'),causes=response.get('block_reasons'),stale=response.get('stale'),phase=response.get('phase'),path=response.get('passwall_path_pending'),fw=response.get('firewall_error'),permit=pm.get('remaining_seconds'),verified=pm.get('verified'),last_success=response.get('last_connectivity_ok'),outcome=ex.get('outcome'),pending=ex.get('mismatch_pending'),beat=hb.get('phase'),ok=hb.get('last_ok'),http=hb.get('http_code'),inconclusive=hb.get('inconclusive'),lease=hb.get('lease_write'),fast=fw.get('phase'))
   time.sleep(max(.08,.68-(clock()-t0)))
 try:
  capture('baseline',6)
  if why=='reload':
   event('fw4-begin')
   run('/etc/init.d/firewall','reload');event('fw4-reload')
   capture('after-reload',40)
   gate('reloaded-stable','allowing',expected,60)
  else:
   event('one-both')
   flag('ip-both-timeout')
   until(lambda:len(request_count('ip-both-timeout','4.ident.me'))>=1,24,.20)
   flag('')
   capture('single-window',16)
   gate('short-result','allowing',expected,54)
   normal('post-short',90)
   capture('second-baseline',4)
   event('sustained-both')
   flag('ip-both-timeout')
   capture('both',52)
   flag('')
   capture('after-both',20)
   gate('recovered','allowing',expected,80)
 finally:
  (D/'stop').touch();worker.wait(timeout=9)
  report('sender.status',worker.returncode,0)
  event('end-observation')
"""
s=s.replace("def exercise():",obs+"def exercise():")
compile(s,'suite.py','exec')
p.write_text(s)

