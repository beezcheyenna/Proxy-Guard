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
topo()
packet_control()
panel=Panel()
spec=panel.add(18341)
uci({'@global_forwarding[0].'+k:v for k,v in dict(tcp_no_redir_ports=18080,udp_no_redir_ports=18080,prefer_nft=1,reload_blackhole=1).items()},'passwall')
client(combo,spec,'tproxy')
cap=start(['python3','-Bu','/mnt/qa/guest/cap.py',str(O/'capture')],O/'cap.log')
until(lambda:(O/'capture.ready').exists())
try:
 for flag in ['1']:
  uci({'@global_forwarding[0].reload_blackhole':flag},'passwall')
  (O/('rules'+flag)).write_text(run('nft','-t','list','table','inet','passwall'))
  assert sample('pre'+flag)==['proxy']*4
  assert sample('bypass'+flag)==['direct']*4
  if flag=='1':
   jobs=[start(LAN+['python3','-Bu','/mnt/qa/guest/'+x+'.py','100'],O/(x+'.log')) for x in ['probes','fresh']]
   until(lambda:(D/'started-watch').exists())
  time.sleep(1)
  event('begin'+flag,wall=time.time())
  p=start(['/etc/init.d/passwall','reload'],O/('reload'+flag))
  while p.poll() is None:
   s=run('nft','list','chain','inet','passwall','PSW_RULE',strict=False)
   write('state',flag=flag,rule=s[:450])
   time.sleep(.04)
  event('end'+flag,wall=time.time(),rc=p.returncode)
  (D/'end-watch').touch();time.sleep(4)
  assert sample('post'+flag)==['proxy']*4
 (D/'end-watch').touch()
 for j in jobs:assert j.wait(timeout=8)==0
finally:
 cap.terminate();cap.wait(timeout=10)
