"""Private QA LAN/WAN router and service fixture; never run on a host."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import sys,os,json,shutil,secrets,uuid,socket,subprocess as sp,time,tempfile,urllib.request,urllib.parse,ssl,hashlib,threading
from pathlib import Path as P
from wire import D,O,write,clock
assert O.is_mount() and P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
D.mkdir(mode=0o700,exist_ok=True)
WAN=['ip','netns','exec','labwan']
LAN=['ip','netns','exec','lablan']
APPS={'pw':'passwall','p2':'passwall2','hp':'homeproxy','nk':'nikki','oc':'openclash'}
def run(*args,strict=True,data=None,t=90,cwd=None):
 with tempfile.TemporaryFile(mode='w+t') as buf:
  res=sp.run(list(map(str,args)),text=True,input=data,stdout=buf,stderr=sp.STDOUT,timeout=t,cwd=cwd)
  buf.seek(0);out=buf.read().strip()
 if res.returncode and strict:raise RuntimeError((args[0],res.returncode,out[-170:] if args[0] in ['ip','nft','ubus']else 'nonzero'))
 return out
def start(args,name,cwd=None):
 with open(name,'ab')as log:
  return sp.Popen(list(map(str,args)),cwd=cwd,stdin=sp.DEVNULL,stdout=log,stderr=sp.STDOUT,start_new_session=True)
def event(step,**info):
 write('milestones',step=step,**info)
 print(round(clock(),3),step,flush=True)
def until(fn,limit=60,pause=.6):
 end=clock()+limit
 while clock()<end:
  v=fn()
  if v:return v
  time.sleep(pause)
 raise TimeoutError(str(fn))
def uci(pairs,config):
 for k,v in pairs.items():
  full=config+'.'+k
  if v is None or isinstance(v,list):run('uci','-q','delete',full,strict=False)
  if isinstance(v,list):
   for z in v:run('uci','add_list',full+'='+z)
  elif v is not None:run('uci','set',full+'='+str(v))
 run('uci','commit',config)
def topo(house=False):
 assert not run('ip','netns','ls') and not run('ip','route','show','default')
 event('network:begin')
 for name,peer,v4,v6 in [('labwan','wqa','10.88.0.2','fd88::2'),('lablan','lqa','10.77.0.2','fd77:88::2')]:
  run('ip','netns','add',name)
  run('ip','link','add',peer,'type','veth','peer','name',peer+'1')
  run('ip','link','set',peer+'1','netns',name)
  for link in ['lo',peer+'1']:run('ip','-n',name,'link','set',link,'up')
  run('ip','-n',name,'addr','add',v4+'/24','dev',peer+'1')
  run('ip','-n',name,'-6','addr','add',v6+'/64','dev',peer+'1','nodad')
  run('ip','link','set',peer,'up')
 if P('/etc/pg-lab-reboot').exists():
  until(lambda:bool(run('ip','link','show','br-lan',strict=False).find('br-lan:')>=0),75)
 run('ip','link','set','lqa','master','br-lan')
 if house:
  (D/'everyday').touch()
  if (D/'dyn').is_file():run('ip','-n','labwan','route','add','local','9.9.10.0/24','dev','lo')
  for j in range(11,23):run('ip','-n','labwan','addr','add','9.9.10.'+str(j)+'/32','dev','lo')
 for k in ['9.9.9.9','9.9.9.10','9.9.9.20']:run('ip','-n','labwan','addr','add',k+'/32','dev','lo')
 for k in ['2001:4860:99::9','2001:4860:99::20']:run('ip','-n','labwan','-6','addr','add',k+'/128','dev','lo','nodad')
 for n,d,g in [('lablan','default','10.77.0.1'),('labwan','10.77.0.0/24','10.88.0.1'),('lablan','default','fd77:88::1'),('labwan','fd77:88::/64','fd88::1')]:
  run('ip','-n',n,'-6' if ':' in g else '-4','route','replace',d,'via',g)
 if P('/etc/pg-lab-reboot').exists():
  until(lambda:'10.88.0.1/24' in run('ip','addr','show','wqa',strict=False),75)
 else:
  dev=next('@device[%d]'%i for i in range(40)if run('uci','-q','get','network.@device[%d].name'%i,strict=False)=='br-lan')
  run('uci','add_list','network.'+dev+'.ports=lqa')
  uci({'lan.device':'br-lan','lan.proto':'static','lan.ipaddr':'10.77.0.1','lan.netmask':'255.255.255.0','lan.ip6addr':['fd77:88::1/64'],
       'wan6':None,'wan':'interface','wan.proto':'static','wan.device':'wqa','wan.ipaddr':'10.88.0.1','wan.netmask':'255.255.255.0','wan.gateway':'10.88.0.2','wan.ip6addr':'fd88::1/64','wan.ip6gw':'fd88::2'},'network')
  uci({'@defaults[0].flow_offloading':0,'@defaults[0].flow_offloading_hw':0,'@zone[1].masq':int(house)},'firewall')
  uci({'@dnsmasq[0].server':['9.9.9.9'],'@dnsmasq[0].noresolv':1},'dhcp')
  run('/etc/init.d/network','reload')
 until(lambda:'10.77.0.1/24' in run('ip','addr','show','br-lan') and '10.88.0.1/24' in run('ip','addr','show','wqa'))
 run('ip','link','set','lqa','master','br-lan')
 run('ip','link','set','lqa','up')
 for k in ['9.9.9.9','9.9.9.10','9.9.9.20']:run('ip','route','replace',k+'/32','via','10.88.0.2','dev','wqa')
 for k in ['2001:4860:99::9','2001:4860:99::20']:run('ip','-6','route','replace',k+'/128','via','fd88::2','dev','wqa')
 if not P('/etc/pg-lab-reboot').exists():run('/etc/init.d/firewall','reload');run('/etc/init.d/dnsmasq','restart')
 run('sysctl','-w','net.ipv4.ip_forward=1','net.ipv6.conf.all.forwarding=1')
 assert not run('ip','-n','labwan','route','show','default')
 run('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','3','-keyout',D/'local.key','-out',D/'local.crt','-subj','/CN=QA namespace only','-addext','basicConstraints=critical,CA:TRUE','-addext','subjectAltName='+','.join('DNS:'+n for n in 'one.test two.test *.zone.example.net *.qa-lab.googlevideo.com api.ipify.org api64.ipify.org www.cloudflare.com www.google.com www.gstatic.com connectivity-check.ubuntu.com 4.ident.me hb.pghb.app'.split()))
 with open('/etc/ssl/certs/ca-certificates.crt','ab')as ca:ca.write(b'\n'+(D/'local.crt').read_bytes())
 ns=P('/etc/netns/labwan');ns.mkdir(exist_ok=True,parents=True)
 (ns/'resolv.conf').write_text('nameserver 9.9.9.9\n')
 start(WAN+['/mnt/service/python','/mnt/qa/guest/wire.py','services'],O/'server.log')
 until(lambda:(D/'ready').exists(),46)
 run(*LAN,'ping','-c','1','-W','3','10.77.0.1')
 event('network:ready',routes=run('ip','route'),wan=run('ip','-n','labwan','route'))
def reachable(ip,port):
 try:
  with socket.create_connection((ip,port),1):return True
 except OSError:return False
class Panel:
 def __init__(self):
  self.dir=D/'panel';self.bin=self.dir/'bin';self.bin.mkdir(parents=True)
  for part in ('geosite.dat','geoip.dat','xray-linux-amd64'):(self.bin/part).symlink_to('/mnt/service/bin/'+part)
  cmd=WAN+['env','XUI_BIN_FOLDER='+str(self.bin),'XUI_LOG_FOLDER='+str(self.dir),'XUI_DB_FOLDER='+str(self.dir),'XUI_INIT_WEB_BASE_PATH=/qa/','/mnt/service/x-ui']
  def option(*args):return run(*cmd,'setting',*args,cwd=self.dir)
  option('-webBasePath','/qa/','-port','20530','-listenIP','10.88.0.2','-username','qa','-password',secrets.token_hex(22))
  self.auth=option('-getApiToken','-tokenName','localQA').split('apiToken: ')[-1].split()[0]
  self.url='http://10.88.0.2:20530/qa/panel/api/'
  self.proc=start(cmd+['run'],self.dir/'xui.log',self.dir)
  until(lambda:reachable('10.88.0.2',20530),50)
  assert not self.api('inbounds/list')
  st=self.api('setting/all',{})
  self.sub='http://10.88.0.2:'+str(st['subPort'])+st['subPath']
  bundle=self.api('xray/',{})
  if isinstance(bundle,str):bundle=json.loads(bundle)
  cfg=bundle['xraySetting']
  if isinstance(cfg,str):cfg=json.loads(cfg)
  cfg['dns']={'servers':['9.9.9.9'],'queryStrategy':'UseIPv4'}
  cfg['log'].update(loglevel='warning',access=str(self.dir/'access.log'),error=str(self.dir/'error.log'))
  for item in cfg['outbounds']:
   if item.get('protocol')=='freedom':item['streamSettings']={'sockopt':{'domainStrategy':'UseIP'}}
  self.api('xray/update',{'xraySetting':json.dumps(cfg)},True)
  time.sleep(2);event('panel:ready',server='3x-ui',version='3.13.0')
 def api(self,path,obj=None,form=False):
  data=None if obj is None else (urllib.parse.urlencode(obj) if form else json.dumps(obj)).encode()
  req=urllib.request.Request(self.url+path,data=data,headers={'Authorization':'Bearer '+self.auth,'Content-Type':'application/x-www-form-urlencoded' if form else 'application/json'})
  with urllib.request.urlopen(req,timeout=40)as f:reply=json.load(f)
  if not reply.get('success'):raise RuntimeError('panel operation '+path)
  return reply.get('obj')
 def add(self,port,protocol='vless',network='tcp',tls=False,sub=None):
  sub=sub or secrets.token_hex(12);ident=P('/etc/pg-lab-reboot').read_text() if P('/etc/pg-lab-reboot').exists() else str(uuid.uuid4())
  account=dict(email='qa'+str(port),subId=sub,enable=True,totalGB=0,expiryTime=0,limitIp=0,reset=0)
  account['id' if protocol in ('vless','vmess') else 'password']=ident
  if protocol=='vmess':account.update(security='auto',alterId=0)
  settings={'clients':[account]}
  if protocol=='vless':settings.update(decryption='none',encryption='none')
  if protocol=='shadowsocks':
   settings.update(method='aes-256-gcm',password=ident,network='tcp,udp');account['method']='aes-256-gcm'
  stream=dict(network=network,security='tls' if tls else 'none')
  if network=='ws':stream['wsSettings']={'path':'/demo','headers':{}}
  if network=='grpc':stream['grpcSettings']={'serviceName':'test','multiMode':False}
  if tls:stream['tlsSettings']={'serverName':'one.test','certificates':[{'certificateFile':str(D/'local.crt'),'keyFile':str(D/'local.key')}],'settings':{'serverName':'one.test'}}
  self.api('inbounds/add',dict(enable=True,port=port,listen='10.88.0.2',up=0,down=0,total=0,expiryTime=0,remark='qa'+str(port),protocol=protocol,settings=json.dumps(settings),streamSettings=json.dumps(stream),sniffing=json.dumps({'enabled':False,'destOverride':[]})))
  rows=self.api('inbounds/list');assert any(x['enable'] and x['port']==port for x in rows)
  until(lambda:reachable('10.88.0.2',port),50)
  event('panel:inbound',protocol=protocol,network=network,tls=tls,port=port,count=len(rows))
  return dict(id=ident,port=port,protocol=protocol,transport=network,tls=tls,subscription=self.sub+sub)

def client(combo,spec,way='redirect'):
 app=APPS[combo[:2]]
 port=str(spec['port'])
 source=spec['subscription']
 event('client:prepare',app=app,way=way)
 if app.startswith('passwall'):
  def quiet():
   t0=clock();count=0
   while clock()-t0<100:
    ready=run('sh','-c','exec 8>>/var/lock/'+app+'.lock; flock -xn 8 && echo ready',strict=False)
    count=count+1 if ready=='ready' else 0
    if count>=5:return
    time.sleep(.6)
   raise TimeoutError('native init still busy')
  for _ in range(80):
   if P('/var/lock/'+app+'_ready.lock').is_file():break
   time.sleep(.6)
  event('client:init-observed',marker=P('/var/lock/'+app+'_ready.lock').is_file())
  quiet()
  core='sing-box' if combo.startswith(('pws','p2s'))else 'xray'
  sub={'qa':'subscribe_list','qa.remark':'QA-local','qa.enabled':1,'qa.url':source,'qa.user_agent':'v2rayN/7','qa.access_mode':'direct'}
  sub.update({'qa.'+k+'_type':core for k in ['ss','vless','trojan','vmess','other']})
  uci(sub,app)
  run('lua','/usr/share/'+app+'/subscribe.lua','start','qa','manual',t=165)
  time.sleep(2);quiet()
  nodes=[r.split('=')[0] for r in run('uci','show',app).splitlines()if r.endswith('=nodes')]
  node=next((v for v in nodes if run('uci','-q','get',v+'.port',strict=False)==port),None)
  if not node:raise RuntimeError('subscription import empty')
  assert run('uci','get',node+'.type').lower()==core
  node=node.split('.')[1]
  common={'@global[0].node':node,'@global[0].enabled':1,'@global[0].node_socks_port':1070,'@global[0].remote_dns':'9.9.9.9','@global_delay[0].start_daemon':1,'@global_delay[0].start_delay':0}
  if spec['tls']:
   common[node+'.tls_pinSHA256']=hashlib.sha256(ssl.PEM_cert_to_DER_cert((D/'local.crt').read_text())).hexdigest().upper()
   common[node+'.tls_serverName']='one.test'
  if app=='passwall':
   common.update({'@global[0].'+k:v for k,v in {'filter_proxy_ipv6':0,'dns_mode':'tcp','use_proxy_list':1,'use_direct_list':1,'use_block_list':1,'use_gfw_list':1,'chn_list':'direct','tcp_proxy_mode':'proxy','udp_proxy_mode':'proxy'}.items()})
   if (D/'coredns').is_file():common.update({'@global[0].dns_shunt':'dnsmasq'})
   common.update({'@global_forwarding[0].'+k:v for k,v in {'ipv6_tproxy':int(way=='tproxy'),'tcp_proxy_way':way,'tcp_redir_ports':'1:65535','udp_redir_ports':'1:65535'}.items()})
  else:common.update({'@global[0].direct_dns_protocol':'udp','@global[0].direct_dns':'9.9.9.9','@global[0].remote_dns_protocol':'tcp','@global_forwarding[0].ipv6_tproxy':1,'@global_forwarding[0].tcp_proxy_way':'tproxy','@global_delay[0].start_daemon':1})
  uci(common,app);event('client:import',core=core,port=port)
 elif app=='homeproxy':
  uci({'subscription.subscription_url':[source],'subscription.allow_insecure':0},app)
  run('ucode','/etc/homeproxy/scripts/update_subscriptions.uc',t=145)
  nodes=[r.split('=')[0]for r in run('uci','show',app).splitlines()if r.endswith('=node')]
  node=next(v.split('.')[1]for v in nodes if run('uci','-q','get',v+'.port',strict=False)==port)
  if way!='stock':uci({'config.routing_port':''},app)
  uci({'config.main_node':node,'config.main_udp_node':'same','config.routing_mode':'global','config.proxy_mode':'tun' if way=='tun' else 'redirect_tproxy','config.dns_server':'tcp://9.9.9.9','config.ipv6_support':1,'control.lan_proxy_mode':'global'},app)
 else:
  assert spec['protocol']=='vless'
  prof={'port':8080,'mixed-port':7890,'socks-port':1080,'redir-port':7891,'tproxy-port':7892,'allow-lan':True,'ipv6':True,'bind-address':'*','mode':'rule','log-level':'info','external-controller':'127.0.0.1:9090','dns':{'listen':'[::]:1053','enable':True,'ipv6':True,'enhanced-mode':'redir-host','default-nameserver':['9.9.9.9'],'nameserver':['udp://9.9.9.9']},'tun':{'enable':way=='tun','device':'nikki'if app=='nikki'else'utun','stack':'mixed','auto-route':False,'auto-detect-interface':False},'proxies':[{'name':'QA','type':'vless','network':'tcp','server':'10.88.0.2','port':int(port),'uuid':spec['id'],'udp':True}],'rules':['MATCH,QA']}
  target=P('/etc/nikki/profiles/qa.yaml'if app=='nikki'else'/etc/openclash/config/qa.yaml')
  target.parent.mkdir(exist_ok=True,parents=True);target.write_text(json.dumps(prof))
  if app=='nikki':
   uci({'config.enabled':1,'config.profile':'file:qa.yaml','proxy.tcp_mode':'tun' if way=='tun' else 'redirect','proxy.udp_mode':'tun' if way=='tun' else 'tproxy','mixin.dns_mode':'redir-host','mixin.dns_nameserver':1,'mixin.ui_url':'','log.scheduled_clear':0,'log.clear_at_stop':0},app)
   for i in range(15):
    key='@nameserver[%s]'%i
    if not run('uci','-q','get','nikki.'+key,strict=False):break
    uci({key+'.nameserver':['udp://9.9.9.9']},app)
  else:
   uci({'config.'+k:v for k,v in {'config_path':str(target),'enable':1,'core_type':'Meta','en_mode':'redir-host-tun' if way=='tun' else 'redir-host','ipv6_enable':1,'enable_v6_udp_proxy':1,'enable_custom_dns':0,'router_self_proxy':1,'disable_udp_quic':0,'geo_auto_update':0,'geosite_auto_update':0,'china_ip_route':0,'china_ip6_route':0,'proxy_mode':'rule'}.items()},app)
 run('/etc/init.d/'+app,'enable');run('/etc/init.d/'+app,'restart',t=190)
 if app.startswith('passwall'):quiet()
 event('client:start',app=app)
 return app

