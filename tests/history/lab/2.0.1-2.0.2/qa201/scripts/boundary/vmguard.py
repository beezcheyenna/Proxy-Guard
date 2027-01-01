if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

import os,sys,time,hashlib,json,fcntl,subprocess as sp,re,contextlib
from pathlib import Path as P
Q=P((_lab_root + '/projects/2.0.1-2.0.2'))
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
 while True:
  with (Q/'logs/cohort.lock').open('a') as lock:
   fcntl.flock(lock,fcntl.LOCK_EX)
   ids=vmstate()
   with (Q/'logs/start.lock').open('a') as other:
    try:fcntl.flock(other,fcntl.LOCK_SH|fcntl.LOCK_NB);busy=False
    except BlockingIOError:busy=True
   armready= sum(n.startswith('qemu-system-aar')for _,n in ids)
   grant=busy or (armready<2 and len((Q/'logs/arm').read_text().splitlines()) < 15 and time.time()%360<260)
   bound=7 if grant and not args[args.index('-name')+1].endswith(('-browser','-peer')) else 11
   if len(ids)<bound and os.getloadavg()[0]<27 and int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])>10*2**20:
    note('before',ids,name=args[args.index('-name')+1])
    p=sp.Popen(args,**kw)
    note('boot',pid=p.pid,name=args[args.index('-name')+1])
    return p
  time.sleep(3)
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

