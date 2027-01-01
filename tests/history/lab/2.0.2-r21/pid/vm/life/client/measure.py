if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from suite import *
import signal,re
assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
def fast():
 try:return json.loads(P('/var/run/proxy-guard/fast.json').read_text())
 except (FileNotFoundError,ValueError):return {}
def ps():
 result=[]
 for d in P('/proc').glob('[0-9]*'):
  try:
   a=(d/'cmdline').read_bytes().strip(b'\0').split(b'\0')
   args=[s.decode(errors='replace')for s in a]
   if not any(x in ' '.join(args[:3]) for x in ('monitor.sh','openclash_watchdog','mihomo','clash_meta','/xray','/sing-box','/sslocal','/naive','/hysteria','fast-watch.uc')):continue
   st=(d/'stat').read_text().rsplit(')',1)[1].split()
   result.append(dict(pid=int(d.name),ppid=int(st[1]),start=int(st[19]),exe=os.readlink(d/'exe'),args=args[:4]))
  except (OSError,ValueError):pass
 return result
def begin():
 topo()
 if scene in ('hy','ss','naive'):
  import peers
  panel=peers.protocols()
  peers.client(scene);app='passwall'
  time.sleep(7)
 else:
  panel=Panel()
  spec=panel.add(18341,'vless','tcp',False)
  app=client(combo,spec,'redirect')
 time.sleep(5)
 print('apps',ps(),flush=True)
 print('pre',sample('pre'),flush=True)
 if scene=='standard':guard(fast_wait_seconds=15,fast_stable_seconds=60)
 else:guard(fast_wait_enabled=0,fast_stable_enabled=0,passwall_log_watch=0,public_hb_interval=3,public_hb_timeout=2,public_hb_fail=2,public_hb_recover=1)
 s=wait_state('allowing',180 if scene=='standard' else 68)
 if s.get('enforcement')!='allowing':raise RuntimeError((s.get('block_reasons'),s.get('reason'),s.get('phase')))
 time.sleep(2)
 print('ready',ps(),fast().get('identities'),fast().get('pid_watch'),flush=True)
 print('sets',run('nft','list','set','inet','proxy_guard','service_ifaces'))
 print('passing',sample('passing'),flush=True)
 return panel,app
def procstat(pid):
 d=P('/proc')/str(pid)
 st=(d/'stat').read_text().rsplit(')',1)[1].split()
 return dict(pid=pid,start=int(st[19]),ppid=int(st[1]),exe=os.readlink(d/'exe'))
def describe():
 s=fast()
 pin=re.search(r'/proc/(\d+)(?:/cmdline)?:(\d+)',s['identities']['tcp'])
 pid=int(pin[1]);p=procstat(pid);assert int(pin[2])==p['start'] and p['exe'].split('/')[-1] in ('xray','sing-box','mihomo','clash_meta','mihomo-meta','mihomo-alpha','sslocal','hysteria','naive')
 parent=p['ppid']
 if parent>1:print('parent',procstat(parent),(P('/proc')/str(parent)/'cmdline').read_bytes()[:192])
 mids=[x['pid']for x in ps() if x['ppid']==1 and len(x['args'])==2 and x['args'][1]in ['/usr/share/passwall/monitor.sh','/usr/share/passwall2/monitor.sh','/usr/share/openclash/openclash_watchdog.sh']]
 w=int(P('/var/run/proxy-guard/fast_watch.pid').read_text())
 pids=[]
 for inf in P('/proc/%d/fdinfo'%w).iterdir():
  try:
   m=re.search('^Pid:\\s*(\\d+)',inf.read_text(),re.M)
   if m:pids.append(int(m[1]))
  except FileNotFoundError:pass
 dns={int(i) for i in re.findall(r'/proc/(\d+)',s['identities'].get('dns') or '')}
 proxy={int(i) for role in ['tcp','udp'] for i in re.findall(r'/proc/(\d+)',s['identities'].get(role) or '')}
 assert not (dns-proxy).intersection(pids),'DNS-only process bound'
 print('watches',pids,'core',p,'managers',mids,'state',s.get('pid_watch'))
 write('watch',watcher=w,core=p,bindings=pids,managers=mids,info=s.get('pid_watch'),trip=s.get('trip'),dns=s['identities'].get('dns'))
 return pid,mids,pids
def bench_net():
 for af,local,via,src in [('-4','10.98.0.2/32','10.88.0.2','10.77.0.2'),('-6','fd98::2/128','fd88::2','fd77:88::2')]:
  run('ip','-n','labwan',af,'addr','add',local,'dev','lo')
  run('ip',af,'route','replace',local,'via',via,'dev','wqa')
  dest=local.split('/')[0]
  print('before-lan',af,run('ip','-n','lablan',af,'route','get',dest,strict=False))
  print('return',af,run('ip',af,'route','get',src,'from',dest,'iif','wqa',strict=False))
  gateway='10.77.0.1' if af=='-4' else 'fd77:88::1'
  run('ip','-n','lablan',af,'route','replace',local,'via',gateway,'dev','lqa1','src',src)
  print('route',af,run('ip',af,'route','get',dest,'from',src,'iif','br-lan',strict=False))
  print('reply',af,run('ip','-n','labwan',af,'route','get',src,'from',dest,strict=False))
  print('ping',af,run(*LAN,'ping6' if af=='-6' else 'ping','-W','1','-c','1',dest,strict=False)[-86:])
def main():
 panel,app=begin()
 side=options[2]
 bench_net()
 core,mids,pids=describe()
 if scene=='observe':
  assert core in pids
  apply({'mode':'monitor'})
  def ready():
   return 'table inet proxy_guard' not in run('nft','list','tables') and not fast().get('holding',True)
  until(ready,60)
  time.sleep(1)
  core,_,pids=describe()
  assert core in pids
  t=fast()['trip'];os.kill(core,signal.SIGKILL)
  until(lambda:fast().get('trip',0)>t and (fast().get('last_process_exit') or {}).get('core'),12,.1)
  assert 'table inet proxy_guard' not in run('nft','list','tables')
  r=rpc('status',{'live':True})
  assert r.get('mode')=='monitor' and not r.get('firewall_present')
  print('PASS monitor observes exit without firewall')
  apply({'passwall_watch':0,'boot_guard':0,'client_auto_ports':0,'passwall_log_watch':0})
  until(lambda: not fast(),35)
  assert 'table inet proxy_guard' not in run('nft','list','tables')
  print('PASS service monitoring disabled')
  return
 plan=['core'] if side=='prev' else (['manager'] if mids else [])+['core']
 if scene=='repeat':plan=['core']*4
 if scene=='jail':
  assert procstat(procstat(core)['ppid'])['exe']=='/sbin/ujail'
  plan=['manager'];mids=[procstat(core)['ppid']]
 if combo.startswith(('p2','pw','oc')) and side=='candidate':assert mids,'monitor not launched'
 if side=='candidate':
  assert core in pids and set(mids)<=set(pids)
  # An unrelated process must not be watched merely because its name or role matches.
  probe=sp.Popen(['/bin/sleep','10'])
  assert probe.pid not in pids
  t=fast()['trip'];probe.terminate();probe.wait()
  time.sleep(.35);assert fast()['trip']==t
  print('PASS unrelated exit and DNS-only exclusion')
 for i,kind in enumerate(plan):
  if i:
   s=wait_state('allowing',180 if scene=='standard' else 70);assert s.get('enforcement')=='allowing'
   if scene=='standard':
    gap=(time.monotonic_ns()-doc['exit_ns'])/1e9
    print('PASS revalidated under wait and stable policy',round(gap,3),'seconds')
   time.sleep(1.2)
   core2,_,pids=describe()
   if scene=='repeat':
    assert core!=core2; core=core2
   else: assert core==core2
  pid=core if kind=='core' else mids[0]
  trial=kind+('-'+str(i) if scene=='repeat' else '')
  path=O/(trial+'-measure.json')
  trip=fast().get('trip',0)
  print('begin trial',kind,pid,trip)
  with (O/(trial+'-stderr.txt')).open('w')as err:
   out=sp.run(['/mnt/qa/guest/bench',str(pid),str([609,68,882,457][i] if scene=='repeat' else [109,234,435,609,747][['pw','p2','oc','nk','hp'].index(combo[:2])])],capture_output=True,text=True,timeout=14)
   print(out.stderr,file=err);print(out.returncode,out.stderr[-245:],out.stdout[:230]);path.write_text(out.stdout)
  time.sleep(.25)
  s=fast();print('after',s.get('holding'),s.get('trip'),s.get('last_process_exit'),s.get('lease_write'))
  setval=run('nft','list','set','inet','proxy_guard','service_ifaces',strict=False)
  print('gate',setval)
  write('after',kind=kind,rc=out.returncode,holding=s.get('holding'),trip=s.get('trip'),old=trip,last=s.get('last_process_exit'),lease=s.get('lease_write'),gate=setval)
  assert out.returncode==0
  assert 'br-lan' not in setval and 'service_ifaces' in setval
  assert s.get('holding') and s.get('trip',0)>trip
  if side=='candidate':
   assert pid in pids and s['last_process_exit'][kind]
  if kind=='manager' and scene!='jail':assert procstat(core)
  if side=='candidate':
   doc=json.loads(path.read_text())
   assert all(q['sent']-q['last']>12 and q['end_tx']>doc['flush_ns']+130000000 for q in doc['paths'].values())
   ctr=run('nft','list','chain','inet','proxy_guard','decision')
   write('counters',trial=trial,lines=[l for l in ctr.splitlines() if 'proxy-guard:services' in l])
   assert any(re.search(r'packets [1-9]',l) for l in ctr.splitlines()if 'proxy-guard:services' in l)
   print('PASS source still sending, WAN stopped, service drops counted')
 print('PASS forwarding and exit')
try:main()
finally:diagnostics()

