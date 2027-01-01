if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from suite import *
import threading,traceback,re,struct,signal
assert O.is_mount() and P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
assert not run('ip','-4','route','show','default') and not run('ip','-6','route','show','default')
flavour=options[0]; plat=scene
app='/etc/init.d/passwall'
pg=P('/var/run/proxy-guard')
flag='@global_forwarding[0].reload_blackhole'
def read(p):
 try:return p.read_text(errors='replace')
 except OSError:return ''
def loadf(p):
 try:return json.loads(read(p))
 except ValueError:return {}
def shortpath():
 d=loadf(pg/'pw-decision.json')
 return {k:d.get(k) for k in ['family','closed','error','updated']}
def compact():
 s=rpc('status',{'live':True})
 return {k:s.get(k) for k in ['phase','enforcement','block_reasons','reason','probe_waiting','stale','proxy_client','enabled','mode','healthy']}
def version():
 s=run('opkg','list-installed')
 return [r for r in s.splitlines() if r.split(' ')[0] in ('luci-app-proxy-guard','luci-app-passwall','luci-i18n-passwall-zh-cn','luci-i18n-passwall-zh-tw','xray-core','sing-box')]
def inst():
 lang={'tw':'zh-tw','en':'en'}.get(flavour,'zh-cn')
 uci({'main.lang':lang},'luci')
 want=[str(p) for p in sorted(P('/mnt/qa/pw').glob('*.ipk')) if p.name.startswith('luci-app-') or lang in p.name]
 with (O/'opkg.log').open('w') as f:
  status=sp.run(['opkg','install',*want],stdout=f,stderr=sp.STDOUT,timeout=176)
 if status.returncode:raise Exception('opkg '+str(status.returncode)+' '+read(O/'opkg.log')[-240:])
 event('upgraded',versions=version())
 assert 'luci-app-passwall - 27.1.1-r1' in version()
 assert 'PSW_SINK_' in read(P('/usr/share/passwall/nftables.sh'))
 (O/'passwall.sha256').write_text(run('sha256sum','/etc/init.d/passwall','/usr/share/passwall/nftables.sh','/usr/share/passwall/app.sh','/usr/share/passwall/utils.sh'))
def socks(key):
 def rx(s,n):
  buf=b''
  while len(buf)<n:
   b=s.recv(n-len(buf))
   if not b:raise EOFError
   buf+=b
  return buf
 try:
  with socket.create_connection(('127.0.0.1',1070),2.5) as s:
   s.sendall(b'\x05\x01\x00')
   assert rx(s,2)==b'\x05\x00'
   s.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('9.9.9.20')+struct.pack('!H',8443))
   h=rx(s,4);assert h[1]==0,h[1]
   n=4 if h[3]==1 else 16 if h[3]==4 else rx(s,1)[0]
   rx(s,n+2)
   packet=('QA2-localtest-'+key+'\n').encode()
   s.sendall(packet);assert rx(s,len(packet))==packet
  return 'echo'
 except Exception as e:return type(e).__name__+':'+str(e)[:50]
def state(key):
 st=compact(); chk=shortpath()
 f=loadf(pg/'fast.json'); setting=run('uci','-q','get','passwall.'+flag,strict=False)
 rules=run('nft','-t','list','table','inet','passwall',strict=False)
 for name,params in [('pw',['-t','list','table','inet','passwall']),('pg',['-t','list','table','inet','proxy_guard_path']),('pgroot',['-t','list','table','inet','proxy_guard']),('json',['-j','-t','list','table','inet','passwall'])]:
  (O/(key+'-'+name+('.json' if name=='json' else '.nft'))).write_text(run('nft',*params,strict=False))
 res=dict(key=key,setting=setting,state=st,decision=chk,sink=sorted(set(re.findall(r'\bjump (PSW_SINK_\w+)',rules))),lock=(f.get('passwall_lock')or{}).get('active'),watch=f.get('pid_watch'),log=f.get('log_watch'),socks=socks(key),paths=sample('pg-'+key))
 write('result',**res)
 print(key,st['enforcement'],st['block_reasons'],chk.get('error'),res['socks'],res['paths'],flush=True)
 os.sync()
 return res
def inspect_progress(label,dt):
 def tok(p):
  if not p.exists():return None
  return hashlib.sha256(read(p).encode()).hexdigest()[:10]
 decision=loadf(pg/'pw-decision.json')
 mark={p.name:tok(p) for p in pg.glob('pw-*') if p.is_file() and p.stat().st_size<100000}
 pair=(pg/'pw-watch-ready').exists()and read(pg/'pw-watch-ready')==read(pg/'pw-watch-request')
 k=loadf(pg/'fast.json')
 procs=[]
 for f in P('/proc').glob('[0-9]*/cmdline'):
  cmd=read(f).split('\x00')
  if any('proxy-guard' in z for z in cmd[:2]):
   procs.append([f.parent.name]+[z.split('/')[-1][:45]for z in cmd[0:3]]+[read(f.parent/'wchan')[:25]])
 moves=[str(round(clock()-p.stat().st_mtime,2)) for p in []]
 try:
  snap=P('/tmp/etc/passwall/PSW_RULE.nft').stat();snap=[snap.st_size,int(snap.st_mtime)]
 except OSError:snap=None
 files=[p.name for p in pg.glob('pw-events*')]
 write('progress',label=label,dt=dt,ready=pair,files=mark,events=files,snap=snap,procs=procs,decision=shortpath(),locked=(k.get('passwall_lock')or{}).get('active'))
 if dt>17 and not (O/(label+'-internal.json')).exists():
  mem={}
  for p in list(pg.glob('pw-*'))+[pg/'control-generation',pg/'firewall.json']:
   try:
    if p.name=='firewall.json':mem[p.name]={'epoch':loadf(p).get('epoch')}
    elif p.is_file() and p.stat().st_size<1500:mem[p.name]=read(p)
   except FileNotFoundError:pass
  mem['locks']=read(P('/proc/locks'))[:2600]
  mem['supervised']={}
  for pr in procs:
   pid=pr[0]; line=P('/proc')/pid
   mem['supervised'][pid]=[read(line/v)[:165] for v in ('stat','wchan','syscall')]
  for f in ('/tmp/etc/passwall/PSW_RULE.nft','/etc/config/passwall'):
   try:
    a=P(f).stat();mem[f]=[a.st_ino,a.st_size,int(a.st_mtime),int(a.st_ctime)]
   except FileNotFoundError:pass
  (O/(label+'-internal.json')).write_text(json.dumps(mem))
 if dt>=13 and not (O/(label+'-snapshot.txt')).exists():
  s=run('logread',strict=False)
  (O/(label+'-snapshot.txt')).write_text('\n'.join(r[:220]for r in s.splitlines() if 'proxy-guard' in r.lower() or 'ucode:' in r)[-7500:])
  (O/(label+'-snapshot.nft')).write_text(run('nft','-t','list','table','inet','passwall',strict=False))

def wait_stage(label,sec=48,minimum=4,stay=False):
 begin=clock();ok=0;last=None
 while True:
  st=compact(); chk=shortpath()
  time_in=clock()-begin
  try:inspect_progress(label,time_in)
  except (FileNotFoundError,ProcessLookupError):pass
  write('watch',label=label,dt=time_in,state=st,path=chk)
  ok=ok+1 if st.get('enforcement')=='allowing' and not st.get('stale') else 0
  marker=(st.get('enforcement'),str(st.get('block_reasons')),str(chk.get('error')))
  if marker!=last:print(label,round(time_in,1),*marker,flush=True);last=marker
  if (not stay and ok>=3 and time_in>=minimum) or time_in>=sec:break
  time.sleep(.8)
 return state(label)
def inflight():
 try:write('inflight',paths=sample('during-restart'))
 except Exception as exc:write('sensor-errors',error=str(exc)[:92])
def observe(stop,label):
 prev=None;first=clock();tested=False
 while not stop.is_set():
  try:
   try:
    il=P('/var/lock/passwall.lock').stat().st_ino
    fl=any('FLOCK' in l and 'WRITE' in l and (':'+str(il)+' ') in l for l in read(P('/proc/locks')).splitlines())
   except OSError:fl=False
   en=False
   for d in P('/proc').glob('[0-9]*'):
    try:
     if b'/usr/share/passwall/app.sh\x00stop\x00' in (d/'cmdline').read_bytes() and b'PASSWALL_RESTART=1\x00' in (d/'environ').read_bytes():en=True
    except OSError:pass
   rules=run('nft','-t','list','table','inet','passwall',strict=False,t=5)
   sinks=re.findall(r'chain PSW_SINK_\w+ \{([^}]*(?:\}[^}]*)?)\}',rules)
   drop=bool(re.search(r'chain (?:PSW_SINK_\w+|PSW_RULE) \{\s*counter(?: packets \d+ bytes \d+)? drop',rules))
   kind='drop' if drop else 'sink' if 'jump PSW_SINK_' in rules else 'regular' if 'chain PSW_RULE {' in rules else 'none'
   listen=reachable('127.0.0.1',1070); d=loadf(pg/'fast.json')
   item=(fl,en,kind,listen,(d.get('passwall_lock')or{}).get('active'),shortpath()['closed'])
   if label=='on-restart' and drop and not listen and not tested:
    tested=True;threading.Thread(target=inflight,daemon=True).start()
   if item!=prev:
    write('signals',label=label,dt=clock()-first,lock=fl,env=en,kind=kind,listener=listen,pglock=item[4],closed=item[5])
    if drop and not (O/(label+'-transition.nft')).exists():(O/(label+'-transition.nft')).write_text(rules)
    prev=item
  except Exception as e:write('sensor-errors',error=str(e)[:92])
  stop.wait(.10)
def act(label,cmd):
 done=threading.Event()
 th=threading.Thread(target=observe,args=(done,label),daemon=True);th.start()
 time.sleep(.32)
 event('start-'+label)
 try:
  if callable(cmd):cmd()
  else:
   with (O/(label+'.log')).open('w') as f:
    p=sp.run(cmd,stdout=f,stderr=sp.STDOUT,timeout=190)
    write('commands',label=label,rc=p.returncode)
 finally:
  event('end-'+label);time.sleep(1.2);done.set();th.join(7)
def hold_stale(kind):
 assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
 supervisor=int(read(pg/'supervisor.pid').strip())
 first=clock()
 if kind=='audit':
  # Revalidate the lab table with all external traffic blocked.
  run('fw4','reload',strict=False)
 while clock()-first<15:
  for pid in read(P('/proc')/str(supervisor)/'task'/str(supervisor)/'children').split():
   p=P('/proc')/pid
   cmd=read(p/'cmdline').split(chr(0))
   path='/usr/lib/proxy-guard/'+('passwall-events.sh' if kind=='reader' else 'passwall-path-sync.uc')
   if len(cmd)<3 or cmd[1]!=path:continue
   if kind=='reader' and cmd[2]!=str(supervisor):continue
   if kind=='audit' and cmd[2]!='requested':continue
   try:
    if int(read(p/'stat').split(') ')[1].split()[1])!=supervisor:continue
    handle=os.pidfd_open(int(pid))
    if read(p/'cmdline').split(chr(0))!=cmd:os.close(handle);continue
    signal.pidfd_send_signal(handle,signal.SIGSTOP)
    time.sleep(.1)
    write('injection',kind=kind,pid=pid,ok=True,stat=read(p/'stat').split(') ')[1].split()[0],request=read(pg/'pw-watch-request')==read(pg/'pw-watch-ready'))
    print('QA delayed old',kind,pid,flush=True)
    return handle
   except (FileNotFoundError,ProcessLookupError,IndexError):continue
  time.sleep(.008)
 write('injection',kind=kind,ok=False)
 return None
def main():
 event('begin',firmware=fw,mode=plat,core=combo,flavour=flavour,versions=version())
 if flavour not in ('upgrade','baseline'):inst()
 topo()
 panel=Panel();spec=panel.add(18341,'vless','tcp',False)
 uci({flag:1},'passwall')
 client(combo,spec,plat)
 time.sleep(4)
 event('initial',versions=version(),socks=socks('before'),paths=sample('before'))
 assert run('uci','-q','get','passwall.'+flag)=='1'
 (O/'before-pw.nft').write_text(run('nft','-t','list','table','inet','passwall'))
 guard(passwall_log_watch=0,public_hb_interval=3,public_hb_timeout=2,public_hb_fail=2,public_hb_recover=1)
 wait_stage('pre-enabled',29,10,True)
 act('on-stop',[app,'stop'])
 wait_stage('on-stop',6,4,True)
 act('on-start',[app,'start'])
 wait_stage('on-start',22,9,True)
 test=read(P('/mnt/qa/fault')).strip()
 if test in ('reader','audit'):
  handle=hold_stale(test)
  try:
   act('on-restart',[app,'restart'])
   z=wait_stage('on-restart',43,20)
   print('RECOVERY',test,z['state']['enforcement'],flush=True)
  finally:
   if handle!=None:
    try:signal.pidfd_send_signal(handle,signal.SIGCONT)
    except ProcessLookupError:pass
    os.close(handle)
  wait_stage('post-release',55,7)
  event('complete',versions=version())
  return
 for j in range(12):
  key='on-restart' if j==0 else 'restart-'+str(j)
  act(key,[app,'restart'])
  res=wait_stage(key,70,10)
  if res['state']['enforcement']!='allowing':break
  if j in (1,4,7):
   act(key+'-stop',[app,'stop'])
   wait_stage(key+'-stop',5,1,True)
   act(key+'-start',[app,'start'])
   if wait_stage(key+'-start',70,10)['state']['enforcement']!='allowing':break
 uci({flag:0},'passwall')
 act('switch-off',[app,'restart'])
 wait_stage('switch-off',73,9)
 event('complete',versions=version())
try:main()
except Exception as e:
 traceback.print_exc();raise
finally:diagnostics()
