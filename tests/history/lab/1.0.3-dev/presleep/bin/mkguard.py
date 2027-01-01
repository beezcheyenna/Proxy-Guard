if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os
s=P(os.environ['S'])
r=P('bin/short.py').read_text().replace("'h04micro')","'h04micro','h04guard')")
r=r.replace(" shutil.copyfile(driver,stage/'driver.py')"," shutil.copyfile(P(os.environ['W'])/'src/tests/native_guarded_suspend.py', stage/'native_guarded_suspend.py')\n shutil.copyfile(driver,stage/'driver.py')")
assert 'h04guard' in r and 'native_guarded_suspend.py' in r
P('bin/guard.py').write_text(r)
f=(s/'h04micro.py').read_text().replace("assert label in ['raw','notify']","assert label in ['hook','managed','pm','cancel','reject','error','pmcancel']")
f=f.replace('stop=time.monotonic()+16','stop=time.monotonic()+23').replace("return [t,proto+str(fam),ok]","return [t,proto+str(fam),ok,time.clock_gettime(time.CLOCK_BOOTTIME)]")
f=f.replace(" cfg={}",""" import native_guarded_suspend as nv,shutil
 assert os.geteuid()==0 and Path(nv.HOOK).is_file() and os.access(nv.HOOK,os.X_OK)
 assert run('uci','get','proxy_guard.main.enabled').strip()=='0'
 nv.command(nv.HOOK,'suspend');nv.command(nv.HOOK,'resume')
 assert not (text('clock-epoch') or '').startswith('pending:')
 nv.command(nv.INIT,'suspend','mem',expected=1)
 if label in ('pm','pmcancel'):
  for file in ('functions','pm-functions'):
   dest=Path('/usr/lib/pm-utils')/file
   assert not dest.exists()
   shutil.copyfile(Path('/mnt/pg-test')/file,dest)
  (E/'runner.sh').write_text('''#!/bin/sh
STASHNAME=pglab
. /usr/lib/pm-utils/pm-functions
mkdir -p "$STORAGEDIR" || exit 1
LOGGING=true
if [ "$1" = suspend ];then
 run_hooks sleep suspend
else
 run_hooks sleep resume reverse
fi
''')
 cfg={}""")
a=f.index('  g=until(fresh');b=f.index("  dump('timing",a)
f=f[:a]+r'''  g=until(fresh,15,'fresh permit',.025)
  pre=measure()
  halt=threading.Event()
  def observe():
   last=''
   while not halt.is_set():
    current=text('clock-epoch')
    if last!=current:
     last=current
     line('epochs.jsonl',measure())
    time.sleep(.003)
  monitor=threading.Thread(target=observe,daemon=True)
  monitor.start()
  if label in ('pm','pmcancel'):
   run('sh',str(E/'runner.sh'),'suspend')
   assert not gate() and nv.epoch().startswith('pending:sleep:')
   if label=='pm':
    with open('/sys/power/state','wb',buffering=0)as dev:assert dev.write(b'mem\n')==4
   else:
    time.sleep(1.3);assert not gate()
   run('sh',str(E/'runner.sh'),'resume')
   assert not nv.epoch().startswith('pending:sleep:')
  elif label=='error':
   # Only in a disposable virtual machine. A read-only fixture refuses the power write.
   assert Path('/.proxy-guard-test-root').is_file() and E.is_mount()
   src=E/'fake-power-state'
   src.write_text('freeze mem disk\n')
   run('mount','-o','bind',str(src),'/sys/power/state')
   try:
    run('mount','-o','remount,bind,ro',str(src),'/sys/power/state')
    nv.command(nv.INIT,'suspend','mem',expected=1)
    assert src.read_text()=='freeze mem disk\n' and nv.epoch()!=pre['epoch']
   finally:run('umount','/sys/power/state')
  elif label=='reject':
   fail=E/'fail';fail.mkdir()
   dummy=fail/'nft';dummy.write_text('#!/bin/sh\necho invoked > /mnt/pg-evidence/revoke-failed\nexit 1\n');dummy.chmod(0o755)
   x=sp.run([nv.HOOK,'suspend'],env=dict(os.environ,PATH=str(fail)+':'+os.environ['PATH']),timeout=6)
   assert x.returncode!=0 and (E/'revoke-failed').exists() and nv.epoch()==pre['epoch']
   nv.exercise('reject')
  else:
   nv.exercise(label)
  post=measure()
  after_gate=gate()
  result.update(suspended=label in ['managed','hook','pm'],pre=pre,post=post,window=g,after=after_gate,slept=post['boot']-pre['boot']-post['mono']+pre['mono'],remaining=g[1]-post['wall'])
''' + f[b:]
f=f.replace("g[1]-time.time()>2.0","g[1]-time.time()>1.65")
f=f.replace('  return result','  halt.set();monitor.join(1)\n  return result')
compile(f,'h04guard','exec')
(s/'h04guard.py').write_text(f)
