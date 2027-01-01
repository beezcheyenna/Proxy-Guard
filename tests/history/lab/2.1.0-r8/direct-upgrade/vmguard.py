# Archived x86_64 lab sources for a direct upgrade from 2.0.1-r2 to 2.1.0-r8.
# This sanitized copy has not been run. Use only a disposable, disconnected KVM lab.
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')
from pathlib import Path as _Path
import os as _os
_lab_root = _Path(_os.environ.get('PG_LAB_ROOT', ''))
_work = _Path(__file__).resolve().parent
if (not _lab_root.is_absolute() or str(_lab_root) == '/' or _lab_root.resolve() != _lab_root
        or not __import__('re').fullmatch(r'/[a-zA-Z0-9_./-]+', str(_lab_root))
        or not (_lab_root / '.proxy-guard-test-root').is_file()
        or _work != _lab_root / 'projects' / 'direct-upgrade'):
    raise SystemExit('Use a marked, disconnected lab with a separate direct-upgrade work directory.')
import os,sys,time,hashlib,json,fcntl,subprocess as sp,re,contextlib
from pathlib import Path as P
Q=_work
assert Q.resolve()==Q
os.umask(0o077)
def vmstate():
 seen=[]
 for fn in P('/proc').glob('[0-9]*/comm'):
  try:
   name=fn.read_text().strip()
   if not name.startswith(('qemu-system','qemu-kvm','kvm','VirtualBoxVM','VBoxHeadless','vmware-vmx','crosvm','firecracker','cloud-hyper','qemu-xen','bhyve','lkvm','xen-qemu','vmm','qemu_microvm')):continue
   if name.startswith(('kvm-','kvm_')) and not (fn.parent/'cmdline').read_bytes():continue
   if name in ('kvm','kvmclock') and not (fn.parent/'cmdline').read_bytes():continue
   seen.append([int(fn.parent.name),name])
  except (FileNotFoundError,ProcessLookupError):pass
 return sorted(seen)
def note(event,ids=None,**data):
 if ids is None:ids=vmstate()
 row=dict(time=time.time(),uptime=time.monotonic(),run=os.environ.get('GROUP7'),event=event,count=len(ids),pids=ids,**data)
 line=json.dumps(row,separators=(',',':'))+'\n'
 with (Q/'logs/vm.jsonl').open('a')as f:f.write(line)
 return row
def waitbelow(n):
 last=0
 while True:
  ids=vmstate()
  if len(ids)<n:return ids
  if time.monotonic()-last>25:note('waiting',ids,need=n);last=time.monotonic()
  time.sleep(.7)
def launch(args,**kw):
 assert args[0]=='qemu-system-x86_64' and args[args.index('-nic')+1]=='none' and '-nodefaults'in args
 devs=[args[i+1] for i,a in enumerate(args)if a=='-netdev']
 assert len(devs) in [1,2]
 for dev in devs:
  assert dev.startswith('stream,')and ',addr.type=unix,addr.path='+str(Q/'staging')+'/' in dev
  assert re.search(r'/[0-9a-f]{8}/(link|transport)$',dev)
 assert not any(c.startswith(('tap,','user,','bridge,','socket,listen=','vde,','vhost-user,'))for c in args)
 with (Q/'logs/start.lock').open('a')as lock:
  fcntl.flock(lock,fcntl.LOCK_EX)
  waitbelow(int(os.environ['CAP7']))
  pre=note('before',name=args[args.index('-name')+1])
  assert pre['count']<int(os.environ['CAP7'])<=8
  p=sp.Popen(args,**kw)
  actual=note('boot',pid=p.pid,name=args[args.index('-name')+1])
  if actual['count']>8:
   p.terminate();p.wait();note('excess-abort',pid=p.pid);raise RuntimeError('concurrency violation')
  return p
def hostmeter(stop):
 prev=None;last=0
 while not stop.is_set():
  ids=vmstate();now=time.monotonic()
  if ids!=prev or now-last>=1:
   st={}
   for pid,comm in ids:
    try:
     z=(P('/proc')/str(pid)/'stat').read_text().rsplit(')',1)[1].split()
     st[pid]=[int(z[11]),int(z[12]),int(z[21])]
    except (OSError,ValueError,IndexError):pass
   note('meter',ids,cpu=P('/proc/stat').read_text().splitlines()[0],load=P('/proc/loadavg').read_text().strip(),pressure=P('/proc/pressure/cpu').read_text()[:120],vm_ticks_rss=st,mem=int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0]),io=P('/proc/pressure/io').read_text()[:120],swap=[s for s in P('/proc/vmstat').read_text().splitlines()if s.startswith('pswp')])
   prev=ids;last=now
   if len(ids)>8:note('external-excess',ids)
  stop.wait(.2)
if __name__=='__main__':print(note('preflight'))
