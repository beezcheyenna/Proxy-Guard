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
 assert args[0]=='qemu-system-aarch64' and args[args.index('-nic')+1]=='none' and '-nodefaults'in args
 assert args.count('-nic')==1 and '-netdev' not in args and '-net' not in args
 assert not any('net-pci' in a or a.startswith(('tap,','user,','bridge,','vde,','vhost-user,')) for a in args)
 assert all(args[i+1].startswith(('virtio-blk-pci,','virtio-rng-pci,')) for i,a in enumerate(args) if a=='-device')
 assert int(os.environ['CAP7'])==8
 # Avoid holding the group's launch lock while waiting. The ARM queue uses up to two of the eight available slots.
 while True:
  ids=vmstate()
  if len(ids)<8 and os.getloadavg()[0]<24 and int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])>10*2**20:
   with (Q/'logs/start.lock').open('a')as lock:
    try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:pass
    else:
     current=vmstate()
     if len(current)<8 and sum(comm.startswith('qemu-system-aar') for _,comm in current)<2:
      name=args[args.index('-name')+1]
      note('before',current,name=name)
      p=sp.Popen(args,**kw)
      actual=note('boot',pid=p.pid,name=name)
      if actual['count']>8:
       p.terminate();p.wait();note('excess-abort',pid=p.pid);raise RuntimeError('concurrency violation')
      return p
  time.sleep(2)
