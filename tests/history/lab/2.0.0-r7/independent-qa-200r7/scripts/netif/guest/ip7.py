if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from netlab import *
import suite as s
def links():
 for a,b in [('qa7a','qa7b'),('qa7c','qa7d')]:
  run('ip','link','add',a,'type','veth','peer','name',b)
  for n in (a,b):run('ip','link','set','dev',n,'up')
 for k,prefix in (('qa7a','fd07:a::1/64'),('qa7b','fd07:b::1/64')):
  uci({k:'interface',k+'.proto':'static',k+'.device':k,k+'.ip6addr':[prefix]},'network')
 run('ubus','call','network','reload');time.sleep(5)
 assert not run('ip','-4','route','show','default') and not run('ip','-6','route','show','default')
def netinfo(label):
 data=json.loads(run('ubus','-t','4','-S','call','network.interface','dump'))['interface']
 observed={r.get('l3_device')or r.get('device'):[x['address']+'/'+str(x['mask'])for key in ('ipv6-address','ipv6-prefix-assignment')for x in r.get(key,[]) if 'address'in x and not x['address'].lower().startswith('fe80:')]for r in data}
 write('netifd7',label=label,observed=observed)
 return observed
def body(mode):
 s.options=['vless','tcp'];s.scene='web'
 links()
 s.expected,s.panel,s.app=s.setup()
 data=netinfo('initial')
 assert data.get('qa7a')and data.get('qa7b')and not data.get('qa7c'),str(data)[:300]
 scopes=['fd77:88::/64','fd07:a::/64']
 import ipaddress
 for prefix in data.get('br-lan',[]):
  net=str(ipaddress.ip_network(prefix,strict=False))
  if net not in scopes:scopes.append(net)
 checked=None
 seq=[('qa7a','matching'),('qa7b','changed'),('qa7a','matching'),('qa7a+qa7c','unavailable')]
 if mode=='changed':seq=seq[:2]
 for index,(add,want)in enumerate(seq):
  entrance=['br-lan',*add.split('+')]
  label=add+'-'+str(index)
  t=clock()
  netinfo(label)
  if not index:
   s.guard(ipv6_scope_mode='detected',sources6=scopes,interfaces=entrance)
  else:s.apply({'interfaces':entrance})
  val={};status={}
  for j in range(23):
   status=s.rpc('status',{'live':True});val=status.get('ipv6_scope')or{}
   write('observations',label=label,elapsed=clock()-t,value=val,enforcement=status.get('enforcement'),mode=status.get('mode'),interfaces=status.get('interfaces'),stale=status.get('stale'))
   if not status.get('stale')and val.get('state')==want and val.get('checked_uptime',0)>=(int(t)-1):break
   time.sleep(.45)
  s.report('scope.'+label,val.get('state'),want)
  s.report('current.'+label,val.get('checked_uptime',0)>=(int(t)-1),True)
  write('switch7',label=label,start=t,elapsed=clock()-t,value=val,previous=checked,requested=entrance,uci=run('uci','get','proxy_guard.main.interfaces'))
  checked=val.get('checked_uptime')
  s.gate('traffic.'+label,'allowing',s.expected,80)
  (O/(label+'.json')).write_text(json.dumps(s.rpc('status'),ensure_ascii=False))
 (D/'session-path').write_text(json.dumps(s.expected))
def finish(mode):
 snap=s.rpc('status')
 s.report('scope.final',(snap.get('ipv6_scope')or{}).get('state'),mode)
 s.expected=json.loads((D/'session-path').read_text())
 s.gate('final-traffic','allowing',s.expected,65)
 s.diagnostics()
if __name__=='__main__':
 mode=sys.argv[4]
 event('netifd-'+sys.argv[3],mode=mode,wall=time.time())
 if sys.argv[3]=='before':body(mode)
 else:finish(mode)

