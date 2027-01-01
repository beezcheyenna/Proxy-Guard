if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P('vm/fwproof/client/measure.py');s=p.read_text()
def change(a,b):
 global s
 assert s.count(a)==1,a
 s=s.replace(a,b)
change("def timed(*args,**kw):","held={}\ndef timed(*args,**kw):")
change("  snap('locked')","  snap('locked')\n  initial=fast()['trip']")
change("""   snap('wait')
   time.sleep(.03)
  fcntl.flock(fd,fcntl.LOCK_UN)""","""   snap('wait')
   s=fast()
   if s.get('holding') and s.get('trip',0)>initial and target not in held:
    stamp=time.monotonic_ns()
    gate=run('nft','list','set','inet','proxy_guard','service_ifaces')
    held[target]=(s,gate)
    write('boundary',target=target,ns=stamp,stage='held',trip=s['trip'],holding=s['holding'],gate=gate)
   time.sleep(.03)
  gate=run('nft','list','set','inet','proxy_guard','service_ifaces')
  write('boundary',target=target,ns=time.monotonic_ns(),stage='late',gate=gate)
  fcntl.flock(fd,fcntl.LOCK_UN)""")
change("""  s=fast();print('after',s.get('holding'),s.get('trip'),s.get('last_process_exit'),s.get('lease_write'))
  setval=run('nft','list','set','inet','proxy_guard','service_ifaces',strict=False)""","""  post=fast();postgate=run('nft','list','set','inet','proxy_guard','service_ifaces')
  write('postunlock',target=pid,kind=kind,ns=time.monotonic_ns(),holding=post.get('holding'),trip=post.get('trip'),gate=postgate,last=post.get('last_process_exit'),lease=post.get('lease_write'),phase=post.get('phase'))
  assert pid in held, 'no holding transition during lock'
  early,late=[x for x in rows('boundary') if x['target']==pid]
  assert early['stage']=='held' and late['stage']=='late'
  assert 'service_ifaces' in late['gate'] and 'br-lan' not in late['gate']
  assert early['ns'] < late['ns'] < next(x['ns'] for x in rows('contention') if x['action']=='unlocked' and x['target']==pid)
  if kind=='core':assert post.get('holding') and 'br-lan' not in postgate
  if 'br-lan' in postgate:assert kind=='manager' and procstat(core) and not post.get('holding') and post.get('trip',0)>trip
  s,setval=held[pid]
  print('in-lock',s.get('holding'),s.get('trip'),s.get('last_process_exit'),s.get('lease_write'))""")
change("one(rep,rep%3!=1,","one(rep,True,")
compile(s,str(p),'exec')
p.write_text(s)
