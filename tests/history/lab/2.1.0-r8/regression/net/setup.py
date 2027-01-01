if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,shutil
obs="""
def runners(tag):
 for role in ('daemon','heartbeat_watch','supervisor','fast_watch'):
  record=P('/var/run/proxy-guard/'+role+'.pid')
  if not record.exists():continue
  try:
   pid=int(record.read_text())
   proc=P('/proc')/str(pid)
   t=(proc/'stat').read_text().rsplit(')',1)[1].split()
   sockets={}
   for f in (proc/'fd').iterdir():
    try:
     m=re.fullmatch(r'socket:\\[(\\d+)\\]',os.readlink(f))
     if m:sockets[m.group(1)]=[int(f.name),next(z for z in (proc/'fdinfo'/f.name).read_text().splitlines() if z.startswith('flags:')).split()[1]]
    except FileNotFoundError:pass
   nls=[]
   for z in (proc/'net/netlink').read_text().splitlines()[1:]:
    a=z.split()
    if a[-1] in sockets and int(a[1])==12:nls.append([*sockets[a[-1]],a[-1],a[2],a[3],a[4],a[-2]])
   write('runner',tag=tag,role=role,pid=pid,started=t[19],children=int(t[13])+int(t[14]),self_ns=clock_ns(pid),t=time.monotonic_ns(),hz=os.sysconf('SC_CLK_TCK'),nice=int(t[16]),sockets=sorted(nls))
   assert int(t[16])==0
  except (OSError,StopIteration,ValueError) as exc:write('runner_issue',tag=tag,role=role,why=str(exc))
"""
for name in ('cross','defaults','renewals','extra'):
 d=P('vm',name)
 for fn in ('vmguard.py','runtime.py'):shutil.copy2(P('vm/life')/fn,d/fn)
 f=d/'route.py'
 s=f.read_text().replace("rev in ('6','7')","rev in ('7','8')").replace("rev=='6'","rev=='7'").replace("os.environ['R6']","os.environ['R7']")
 s=s.replace("'usr/lib/ucode/proxy_guard_observe.so',","'usr/lib/ucode/proxy_guard_observe.so','usr/libexec/proxy-guard-core','usr/lib/lua/proxy_guard_native.so',")
 assert 'proxy-guard-core' in s and "rev=='7'" in s
 f.write_text(s)
 f=d/'client/init.sh';s=f.read_text().replace('|6|7) version','|6|7|8) version');assert '|8) version' in s;f.write_text(s)
 f=d/'client/measure.py';s=f.read_text().replace('if int(a[16])!=nice:os.setpriority(os.PRIO_PROCESS,tid,nice)','assert int(a[16])==nice==0').replace('nice in [0,-5,-10]','nice==0')
 assert 'os.setpriority' not in s
 s=s.replace('def clock_ns(pid):',obs+'\ndef clock_ns(pid):')
 s=s.replace(' tasks0=sched();load0=cpuinfo()',""" runners(label+'-first')
 tasks0=sched();load0=cpuinfo()""").replace(' load1=cpuinfo();tasks1=sched()',""" load1=cpuinfo();tasks1=sched()
 runners(label+'-last')""")
 s=s.replace(" setwatch('startup')"," setwatch('startup')\n runners('startup')").replace(" notify('all passed')"," runners('end')\n notify('all passed')")
 compile(s,str(f),'exec');f.write_text(s)
