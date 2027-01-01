"""One bounded isolated run. All endpoints live inside this disposable guest."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,time,sys,json,socket,threading,subprocess as sp,hashlib,concurrent.futures,traceback,signal,statistics
from pathlib import Path as P
O=P('/mnt/pg-evidence');R=P('/var/run/proxy-guard');D=P('/tmp/pg-offline-fixture')
assert os.geteuid()==0 and O.is_mount() and P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
clock=time.monotonic
def stamp():return dict(up=round(clock(),3),wall=round(time.time(),3))
def append(f,rec):
 with (O/f).open('a')as out:print(json.dumps(dict(**stamp(),**rec),ensure_ascii=False,separators=(',',':')),file=out)
def write(f,v):
 p=O/f;q=p.with_suffix('.part');q.write_text(json.dumps(v,ensure_ascii=False));q.replace(p)
def call(*a,timeout=25,check=True):
 p=sp.run(a,capture_output=True,text=True,timeout=timeout)
 if check and p.returncode:raise RuntimeError((a[:4],p.returncode,p.stderr[-280:]))
 return p.stdout.strip()
def read(path):
 try:return json.loads(path.read_text())
 except (ValueError,OSError):return {}
def state():return json.loads(call('ubus','-t','12','call','proxy_guard','status',timeout=16))
def tcp(family,ip,source):
 s=socket.socket(family,socket.SOCK_STREAM);s.settimeout(2);s.bind((source,0));s.connect((ip,23456));return s
nodes={'4':(socket.AF_INET,'9.9.9.9','10.77.0.2'),'6':(socket.AF_INET6,'2001:4860:99::9','fd77:88::2')}
def check_flow(name):
 fam,ip,src=nodes[name[-1]];start=clock()
 try:
  with socket.socket(fam,socket.SOCK_DGRAM if name.startswith('udp')else socket.SOCK_STREAM)as s:
   s.settimeout(1.8);s.bind((src,0));s.connect((ip,23456))
   token=os.urandom(40);s.sendall(token);received=s.recv(70)
   return (received==token,round((clock()-start)*1000,2))
 except OSError as e:return (False,str(e)[:70])
def exercise(key):
 st={'up':clock(),'bytes':0,'errors':0,'reconnects':0,'max_ms':0,'healthy':False}
 progress[key]=st;s=None
 while True:
  t=clock()
  try:
   if s is None:s=tcp(*nodes[key]);st['reconnects']+=1
   payload=os.urandom(8192);s.sendall(payload);got=b''
   while len(got)<len(payload):
    piece=s.recv(len(payload)-len(got))
    if not piece:raise OSError('closed')
    got+=piece
   if got!=payload:raise OSError('data mismatch')
   st.update(healthy=True,up=round(clock(),3),bytes=st['bytes']+len(got),max_ms=max(st['max_ms'],round((clock()-t)*1000,1)))
  except OSError as exc:
   if s:s.close()
   s=None;st.update(up=round(clock(),3),healthy=False,errors=st['errors']+1,last_error=str(exc)[:65]);time.sleep(1)
  time.sleep(.25)
progress={}
if sys.argv[1:] == ['wire']:
 for k in nodes:threading.Thread(target=exercise,args=(k,),daemon=True).start()
 with concurrent.futures.ThreadPoolExecutor(max_workers=4)as pool:
  for command in sys.stdin:
   labels=['tcp4','tcp6','udp4','udp6'];flows=dict(zip(labels,pool.map(check_flow,labels)))
   print(json.dumps(dict(flows=flows,streams=progress)),flush=True)
 sys.exit(0)
def identities():
 out={}
 for name in ['daemon','fast_watch','heartbeat_watch','supervisor']:
  try:
   pid=(R/(name+'.pid')).read_text().strip();p=P('/proc')/pid
   if not pid.isdigit():continue
   stat=(p/'stat').read_text().split(') ',1)[-1].split()
   out[name]=[pid,stat[19],int(stat[11])+int(stat[12]),int(stat[21])*os.sysconf('SC_PAGESIZE')//1024,len(list((p/'fd').iterdir()))]
  except (OSError,ValueError,IndexError):pass
 return out
def network():
 assert {x.split()[0] for x in call('ip','netns','list').splitlines()}=={'pgwan','pglan'}
 for family in ('-4','-6'):
  routes=call('ip',family,'route','show','default').splitlines()
  assert routes and all('dev pgwan0' in row for row in routes),routes
def outage(on):
 a=['ip','netns','exec','pgwan','nft']
 if on:call(*a,'add table inet pg_day; add chain inet pg_day outage { type filter hook input priority -299; policy accept; }; add rule inet pg_day outage tcp dport 443 counter drop')
 else:call(*a,'delete','table','inet','pg_day',check=False)
def node(choice):
 call('uci','set','passwall.@global[0].node='+choice);call('uci','commit','passwall')
def restart():
 return sp.Popen(['/etc/init.d/passwall','restart'],stdin=sp.DEVNULL,stdout=(O/'restart.log').open('ab'),stderr=sp.STDOUT)
def expect(condition,reason):
 if not condition:raise RuntimeError(reason)
def run():
 global wire,peer
 network()
 manifest=read(P('/mnt/pg-test/runtime-manifest.json'))['files']
 assert len(manifest)==94 and all(hashlib.sha256(P(p).read_bytes()).hexdigest()==h for p,h in manifest.items())
 config=read(D/'backend.json');config['inbounds'][0]['port']=18081
 (D/'b.json').write_text(json.dumps(config))
 peer=sp.Popen(['ip','netns','exec','pgwan','xray','run','-config',str(D/'b.json')],stdout=(O/'peer2.log').open('ab'),stderr=sp.STDOUT,stdin=sp.DEVNULL)
 lines=call('uci','show','passwall.fixture').splitlines()
 assert lines and all(l.startswith('passwall.fixture') for l in lines)
 for row in lines:call('uci','set',row.split('=',1)[0].replace('passwall.fixture','passwall.pgday',1)+'='+row.split('=',1)[1].strip("'"))
 call('uci','set','passwall.pgday.remarks=Lab second endpoint');call('uci','set','passwall.pgday.port=18081');call('uci','commit','passwall')
 time.sleep(1);expect(peer.poll() is None,'backend B')
 for port in [18080,18081]:
  reply=call('curl','-q','--socks5-hostname','10.88.0.2:'+str(port),'-o','/dev/null','-w','%{http_code}','--max-time','8','https://one.test/generate_204')
  expect(reply=='204','unavailable isolated upstream '+str(port))
 outage(True);outage(False)
 wire=sp.Popen(['ip','netns','exec','pglan','python3','-B','-u',__file__,'wire'],stdin=sp.PIPE,stdout=sp.PIPE,stderr=(O/'wire.err').open('wb'),text=True)
 def sample():
  import select
  wire.stdin.write('sample\n');wire.stdin.flush()
  expect(select.select([wire.stdout],[],[],9)[0],'probe stalled')
  return json.loads(wire.stdout.readline())
 until=clock()+250
 while clock()<until:
  current=state()
  if current.get('enforcement')=='allowing' and (current.get('fast_watch')or{}).get('phase')=='normal' and all(v[0] for v in sample()['flows'].values()):break
  time.sleep(3)
 else:raise RuntimeError('healthy normal baseline not observed')
 started=clock();wall=time.time();duration=86400;nodesw='fixture';op=None
 actions={};events=[];records=bad=0;last={};slow=0
 for i in range(12):
  at=1800+i*7200
  kind=['loss','reload','node','flap','restart','node'][i%6]
  actions[at]=kind
  if kind in ('loss','flap'):actions[at+70]='restore'
  if kind=='flap':actions[at+105]='loss';actions[at+155]='restore'
 queue=sorted(actions.items());written=0;planned='steady';finish=0
 write('started.json',dict(start=wall,duration=duration,actions=queue,boot=P('/proc/sys/kernel/random/boot_id').read_text().strip(),pid=os.getpid(),initial=identities()))
 print('SOAK_READY',int(wall),int(wall+duration),flush=True)
 while clock()<started+duration:
  elapsed=round(clock()-started,3)
  if queue and elapsed>=queue[0][0]:
   at,planned=queue.pop(0);finish=at+240
   network();ev=dict(elapsed=elapsed,action=planned)
   if planned=='reload':call('/etc/init.d/firewall','reload',timeout=65)
   if planned in ('loss','flap','restore'):outage(planned!='restore')
   if planned=='node':
    nodesw='pgday' if nodesw=='fixture' else 'fixture';node(nodesw);ev['node']=nodesw;op=restart()
   if planned=='restart':op=restart()
   append('actions.jsonl',ev);events.append(ev)
  if op and op.poll()!=None:
   append('actions.jsonl',dict(elapsed=elapsed,returncode=op.returncode));op=None
  if elapsed>finish:planned='steady'
  row=dict(elapsed=elapsed,event=planned,node=nodesw)
  try:
   status=state();fast=status.get('fast_watch')or{}
   row.update(enforcement=status.get('enforcement'),phase=fast.get('phase'),last=status.get('last_probe_id'),reason=status.get('reason'),permit=status.get('permit'),supervision=(status.get('supervision')or{}).get('state'),processes=identities())
   row.update(sample());ok=sum(int(v[0])for v in row['flows'].values())
   row['ok']=ok
   anomalous=(planned=='steady' and (ok!=4 or row['enforcement']!='allowing')) or (row['enforcement']=='blocked' and ok!=0)
   if anomalous:
    row['after']=state().get('enforcement');bad+=1;append('review.jsonl',row)
    if bad<=25:
     (O/('rules-%03d.txt'%bad)).write_text(call('nft','list','table','inet','proxy_guard',check=False))
   if ok==4 and any(v[1]>750 for v in row['flows'].values()):slow+=1
  except Exception as e:
   row['error']=repr(e)[:250];bad+=1;append('review.jsonl',row)
   if wire.poll()!=None or peer.poll()!=None:raise
  records+=1;append('samples.jsonl',row)
  if elapsed>=written:
   written=elapsed+60
   network()
   status=dict(started=wall,elapsed=elapsed,records=records,review=bad,slow=slow,last=row)
   write('progress.json',status);os.sync();print('SOAK_SAMPLE',round(elapsed),records,bad,row.get('enforcement'),row.get('ok'),flush=True)
   for f in [D/'backend.log',D/'servers.log',O/'peer2.log']:
    if f.is_file() and f.stat().st_size>8*2**20:
     with f.open('r+b')as out:out.truncate(0)
  time.sleep(2 if planned!='steady' else 10)
 end=state();network();post=sample()
 result=dict(started=wall,seconds=clock()-started,samples=records,review=bad,events=events,final=end.get('enforcement'),post=post,processes=identities(),slow=slow)
 result['ok']=result['seconds']>=duration and not queue and not bad and result['final']=='allowing' and all(v[0]for v in post['flows'].values())
 write('complete.json',result)
 print('SOAK_END',result['seconds'],result['ok'],flush=True)
 return result['ok']
wire=peer=None
try:ok=run()
except BaseException:
 write('failure.json',dict(**stamp(),error=traceback.format_exc()[-1800:]));traceback.print_exc();raise
finally:
 try:outage(False)
 except Exception:pass
 for p in (wire,peer):
  if p and p.poll() is None:p.terminate()
 os.sync()
sys.exit(0 if ok else 1)
