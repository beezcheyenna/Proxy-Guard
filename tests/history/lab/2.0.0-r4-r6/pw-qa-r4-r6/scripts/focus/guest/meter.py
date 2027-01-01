if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from wire import clock,write
from pathlib import Path as P
import time,os,re,json
def sample(stop):
 prev=clock();next_cpu=0;lastowners=None;inodes={};locks='/proc/locks';last_error=0
 while not stop.is_set():
  t=clock()
  try:
   if t-prev>.23:write('delay',gap=t-prev)
   prev=t
   if t>=next_cpu:
    next_cpu=t+1
    inodes={}
    for f in ['/var/run/fw4.lock','/var/lock/proxy-guard-split.lock','/var/lock/fw4.lock','/var/run/proxy-guard/worker.lock']:
     try:inodes[P(f).stat().st_ino]=f
     except FileNotFoundError:pass
    stat=P('/proc/stat').read_text().splitlines()[0]
    write('cpu',ticks=stat,load=P('/proc/loadavg').read_text().split()[:4],wall=time.time(),clock=clock(),pressure=P('/proc/pressure/cpu').read_text().splitlines()[0] if P('/proc/pressure/cpu').exists()else None,locks_visible=P(locks).exists(),paths=list(inodes.values()))
   owners=[]
   if P(locks).exists():
    for row in P(locks).read_text().splitlines():
     part=row.replace('->','').split()
     if len(part)<6:continue
     inode=part[5].split(':')[-1]
     if not inode.isdigit()or int(inode)not in inodes:continue
     pid=part[4]
     try:name=(P('/proc')/pid/'comm').read_text().strip()
     except OSError:name=None
     owners.append([inodes[int(inode)],pid,name,'wait'if '->'in row else 'held',part[3]])
   if owners!=lastowners:write('lock-owners',owners=owners);lastowners=owners
  except Exception as exc:
   if t-last_error>10:write('meter-error',error=str(exc)[:120]);last_error=t
  stop.wait(.09)

