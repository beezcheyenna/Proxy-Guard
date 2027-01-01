if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
for f in ['scripts/current/vmguard.py','repeat/vmguard.py']:
 p=P(f);s=p.read_text()
 a=s.index(" with (Q/'logs/start.lock')")
 b=s.index('def hostmeter',a)
 s=s[:a]+""" while True:
  with (Q/'logs/cohort.lock').open('a') as lock:
   fcntl.flock(lock,fcntl.LOCK_EX)
   ids=vmstate()
   if len(ids)<11 and os.getloadavg()[0]<27 and int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])>10*2**20:
    note('before',ids,name=args[args.index('-name')+1])
    p=sp.Popen(args,**kw)
    note('boot',pid=p.pid,name=args[args.index('-name')+1])
    return p
  time.sleep(3)
"""+s[b:];p.write_text(s)
p=P('repeat/guest-life.py')
s=p.read_text().replace(' verify(True)',""" if when=='before':
  for delay in (0,2,8,15):
   time.sleep(delay)
   stat=state()
   print('READBACK',delay,stat.get('phase'),stat.get('enabled'),run('uci','get','proxy_guard.main.enabled'))
   (out/f'upgrade-{delay}.uci').write_text(run('uci','export','proxy_guard'))
   (out/f'upgrade-{delay}.json').write_text(json.dumps(stat))
   print(cmd('sh','-c','ls -la /etc/config/proxy_guard*;sha256sum /etc/config/proxy_guard*; /etc/init.d/proxy-guard status; cat /etc/opkg.conf 2>/dev/null',check=False).stdout)
   if stat.get('enabled'):break
  (out/'upgrade-syslog').write_text(run('logread'))
 verify(True)""")
p.write_text(s)
