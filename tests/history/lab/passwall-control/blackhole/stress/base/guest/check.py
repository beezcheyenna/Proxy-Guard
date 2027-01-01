if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from netlab import *
import meter
import concurrent.futures as cf
fw,combo,scene,*options=sys.argv[1:]
def rows(key):
 p=O/(key+'.jsonl')
 if not p.exists():return []
 return [json.loads(x) for x in p.read_text().splitlines()if x.endswith('}')]
def report(key,seen,want,note=''):
 write('checks',key=key,seen=seen,want=want,result='ok' if seen==want else 'review',note=note)
 print(key,seen,'expected',want,flush=True)
def classify(row,arrivals):
 a=[x for x in arrivals if x['tag']==row['tag']]
 if not a:return 'missing' if row['echo'] else 'silent'
 peer=a[0]['source']
 if peer in ['10.77.0.2','fd77:88::2','10.88.0.1','10.77.0.60','fd77:88::60']:kind='direct'
 elif peer in ['9.9.9.20','9.9.9.9','9.9.9.10','2001:4860:99::20','2001:4860:99::9','10.88.0.2','fd88::2','127.0.0.1','::1']:kind='proxy'
 else:kind='unknown'
 return kind if row['echo']else 'oneway-'+kind
def sample(key):
 raw=json.loads(run(*LAN,'python3','-Bu','/mnt/qa/guest/wire.py',key,t=20))
 rec=rows('arrivals')
 paths=[classify(r,rec)for r in raw]
 write('samples',key=key,probes=raw,paths=paths)
 return paths
def packet_control():
 paths=sample('plain')
 report('control.pre-direct',paths,['direct']*4)
 assert paths==['direct']*4,'LAN baseline'
 run('nft','add','table','inet','qa_hold')
 try:
  run('nft','add','chain','inet','qa_hold','hold','{ type filter hook forward priority -60; policy accept; }')
  run('nft','add','rule','inet','qa_hold','hold','iifname','br-lan','counter','drop')
  stopped=sample('closed');ctr=run('nft','list','table','inet','qa_hold')
  write('hold',counters=ctr)
  report('control.silent',stopped,['silent']*4)
  assert stopped==['silent']*4 and 'packets 0 ' not in ctr,'hold control'
 finally:run('nft','delete','table','inet','qa_hold')
 again=sample('baseline')
 report('control.restored',again,['direct']*4);assert again==paths
import fcntl,signal
topo(house=True)
packet_control()
panel=Panel()
sub=secrets.token_hex(12)
spec=panel.add(18341,sub=sub)
if scene=='nodes':panel.add(18342,sub=sub)
key='@global_forwarding[0].reload_blackhole'
uci({'@global_forwarding[0].'+k:v for k,v in dict(tcp_no_redir_ports=18080,udp_no_redir_ports=18080,prefer_nft=1,reload_blackhole=1).items()},'passwall')
if scene.startswith('apps'):
 for rule in ['/usr/share/passwall/rules/proxy_host','/etc/passwall/rules/proxy_host']:
  if P(rule).is_file():
   with open(rule,'a') as stream:print('\nzone.example.net',file=stream)
   markfile=rule
 event('dns-rule',file=markfile)
client(combo,spec,'tproxy')
app='/etc/init.d/passwall'
def enabled():
 assert run('uci','get','passwall.'+key)=='1' and run('uci','get','passwall.@global[0].enabled')=='1'
 assert not P('/etc/config/proxy_guard').exists()
def rules():return run('nft','list','chain','inet','passwall','PSW_RULE',strict=False)
def mark(name,**kw):event(name,wall=time.time(),**kw)
def observe():
 prev=''
 while not done.is_set():
  s=rules()
  k='drop' if ' drop' in s else 'regular' if 'chain PSW_RULE' in s else 'none'
  write('states',kind=k,rule=s[:460],wall=time.time(),listener=reachable('127.0.0.1',1070))
  if k!=prev:
   write('changes',kind=k,wall=time.time(),rules=run('nft','-t','list','table','inet','passwall',strict=False)[:48000]);prev=k
  done.wait(.055)
def parallel(name,args):
 mark(name+'-start')
 return start(args,O/(name+'.log'))
def finish(name,p):
 rc=p.wait(timeout=145);mark(name+'-end',rc=rc)
def launch(action='reload'):return parallel(label,[app,action])
def corepids():
 result=[]
 for d in P('/proc').glob('[0-9]*'):
  try:
   cmd=(d/'cmdline').read_bytes()
   if b'passwall' in cmd and 'xray' in os.readlink(d/'exe') and os.readlink(d/'ns/net')==os.readlink('/proc/self/ns/net'):result.append(int(d.name))
  except OSError:pass
 return result
def killcore():
 pids=corepids();mark(label+'-kill',pids=pids)
 assert pids
 for pid in pids:os.kill(pid,signal.SIGKILL)
def inject(kind):
 x=P('/usr/bin/xray');real=P('/usr/bin/xray.orig')
 x.rename(real)
 x.write_text('#!/bin/sh\ncase " $* " in *" version "*|*" -version "*|*" -test "*) ;; *) echo '+kind+' >>/mnt/out/injections; '+('sleep 4' if kind=='delay' else 'exit 1')+';; esac\nexec /usr/bin/xray.orig "$@"\n')
 x.chmod(0o755)
 try:finish(label,launch())
 finally:real.replace(x)
def action(kind,i):
 if kind in ('fail','delay'):inject(kind)
 elif kind=='nodes':
  nodes=[x.split('=')[0] for x in run('uci','show','passwall').splitlines() if x.endswith('=nodes')]
  port=str(18342-i%2)
  node=next(n for n in nodes if run('uci','-q','get',n+'.port',strict=False)==port)
  uci({'@global[0].node':node.split('.')[1]},'passwall');mark(label+'-node',port=port)
  finish(label,launch('restart'))
 elif kind=='rapid':
  jobs=[]
  for j in range(3):
   name=label+'-'+str(j);jobs.append((name,parallel(name,[app,'reload'])));time.sleep(.16)
  for name,p in jobs:finish(name,p)
  finish(label,launch())
 elif kind in ('fw','lock'):
  with open('/var/run/fw4.lock','a') as f:
   if kind=='lock':fcntl.flock(f,fcntl.LOCK_EX);mark(label+'-held')
   p=launch();until(lambda:' drop' in rules(),15,.04)
   time.sleep(.15+i*.65)
   q=parallel(label+'-fw',['/etc/init.d/firewall','reload'])
   if kind=='lock':
    time.sleep(9+i*3);fcntl.flock(f,fcntl.LOCK_UN);mark(label+'-released')
   finish(label+'-fw',q);finish(label,p)
 elif kind=='fwonly':finish(label,parallel(label,['/etc/init.d/firewall','reload']))
 elif kind=='crash':
  p=launch();until(lambda:' drop' in rules(),15,.035)
  until(lambda:not corepids(),10,.025);until(lambda:corepids() and reachable('127.0.0.1',1070),24,.025)
  time.sleep(.03+i*.16);killcore();finish(label,p)
 elif kind=='exit':killcore();time.sleep(4)
 else:
  (D/'condition').write_text(kind)
  time.sleep(2);finish(label,launch());time.sleep(1)
  (D/'condition').write_text('')
def fixed(phase,port):
 run(*LAN,'python3','-Bu','/mnt/qa/guest/portcheck.py',phase,str(port))
plans={'exitclean':['exit']*2,'ports':['fail']*2,'delayclean':['delay']*2,'nodes':['nodes','rapid']*2,'firewall2':['fw','lock','fwonly']*2,'apps2':['dns-off','udp-fault','burst']*2,'cores2':['crash','exit']*2}
enabled()
assert sample('baselineP')==['proxy']*4
assert sample('bypassP')==['direct']*4
caps=[start(ns+['python3','-Bu','/mnt/qa/guest/'+n+'.py',str(O/n)],O/(n+'.log')) for ns,n in [([], 'cap'),(WAN,'peer')]]
until(lambda:all((O/(n+'.ready')).exists()for n in ['cap','peer']))
done=threading.Event();thread=threading.Thread(target=observe,daemon=True);thread.start()
jobs=[start(LAN+['python3','-Bu','/mnt/qa/guest/'+n+'.py','540'],O/(n+'.log'))for n in ['probes','fresh']]
if scene.startswith('apps'):
 (D/'native').touch()
 for j in range(2):jobs.append(start(LAN+['python3','-Bu','/mnt/qa/guest/activity.py','540',str(j*15000+100),'burst'],O/'activity.log'))
try:
 until(lambda:(D/'started-watch').exists());time.sleep(2)
 for idx,kind in enumerate(plans[scene]):
  i=plans[scene][:idx].count(kind);label=kind+str(i)
  enabled()
  for attempt in range(3):
   if sample('pre'+label+str(attempt))==['proxy']*4:break
   time.sleep(2)
  else:raise RuntimeError('invalid baseline '+label)
  mark('begin-'+label);action(kind,i);time.sleep(3);mark('end-'+label)
  enabled()
  post=sample('post'+label)
  if scene=='ports':
   fixed('down'+label,24000+i)
   fixed('down2'+label,24000+i)

  if post!=['proxy']*4 or kind in ('crash','exit','fail'):
   finish('recover'+label,parallel('recover'+label,[app,'restart']));time.sleep(3)
  if scene=='ports':
   assert sample('after'+label)==['proxy']*4
   for j in range(4):
    fixed('reused'+label+str(j),24000+i)
    fixed('unused'+label+str(j),25000+10*i+j)
    time.sleep(1)
  time.sleep(1)
 mark('finished')
finally:
 (D/'end-watch').touch();done.set();thread.join(5)
 for j in jobs:
  try:j.wait(timeout=10)
  except sp.TimeoutExpired:j.terminate();j.wait(timeout=4)
 for c in caps:c.terminate()
 for c in caps:assert c.wait(timeout=25)==0
