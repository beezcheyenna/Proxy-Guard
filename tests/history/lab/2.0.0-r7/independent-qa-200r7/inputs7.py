if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from svc7 import *
import socket as so
def checkdraft(k,changes,expected=True):
 raw={**original,**changes}
 before=clock();result=json.loads(run('ubus','-t','18','-S','call','proxy_guard','preflight',json.dumps({'draft':json.dumps(raw,ensure_ascii=False)},ensure_ascii=False),t=22))
 assert isinstance(result,dict)
 write('draft',case=k,updates=changes,verdict=result,start=before)
 check(k,result.get('ok'),expected,result.get('error')or'')
 return {q.get('code'):q.get('level')for q in result.get('checks',[])}
def matrix():
 checkdraft('baseline',{})
 for key in ('socks_port','udp_port','proxy_ports','dns_ports'):
  for n,raw in enumerate(['0','65536','-1','1.5','1e2','0x40',' 53','53 ','+1','a','1','65535','0023','1079','',1,65535,1.25]):
   valid=str(raw).isascii()and str(raw).isdecimal() and 1<=int(raw)<=65535
   change={key:[raw] if key.endswith('_ports')else raw}
   if key=='udp_port':change.update(udp_check='1',udp_server='9.9.9.9',udp_query='udp.test')
   checkdraft('port.'+key+'.'+str(n),change,valid)
 for n,data in enumerate([['22','0','128'],['53','0053'],['1','65535'],list(map(str,range(100,117))),list(map(str,range(100,116)))]):
  checkdraft('multi.'+str(n),{'proxy_ports':data,'dns_ports':['53']},n in (2,4))
 for key,switch,value in [('udp_port','udp_check','0'),('udp_timeout','udp_check','99'),('self_heal_limit','self_heal','11'),('self_heal_window','self_heal','0'),('self_heal_stale','self_heal','-11'),('self_heal_cooldown','self_heal','0'),('api_default_seconds','api_enabled','0'),('api_max_seconds','api_enabled','0'),('diagnostics_interval','api_enabled','0'),('diagnostics_ttl','api_enabled','0'),('schedule_end','schedule_enabled','26:89:65')]:
  for enabled in (0,1):
   change={key:value,switch:str(enabled)}
   if switch=='udp_check':change['udp_server']='9.9.9.9';change['udp_query']='udp.test'
   checkdraft('hidden.'+key+'.'+str(enabled),change,not enabled)
 for n,(host,want) in enumerate([('x.test',True),('a'*63+'.test',True),('a'*64+'.test',False),('.'.join(['a'*63]*3+['y'*61]),True),('.'.join(['a'*63]*3+['y'*62]),False),('x..test',False),('x.test.',False),('-x.test',False),('x-.test',False),('x.test:8443',False),('127.0.0.1',False),('name',False)]):
  checkdraft('https.'+str(n),{'check_mode':'web','targets':['https://'+host+'/health|204','https://two.test/health|204']},want)
def listener():
 for name,ip,want in [('loop','127.0.0.1','ok'),('mapped','::ffff:127.0.0.1','ok'),('v6','::1','warning'),('all-v6','::','warning')]:
  with so.socket(so.AF_INET6 if ':'in ip else so.AF_INET,so.SOCK_STREAM)as sock:
   if ':'in ip:sock.setsockopt(so.IPPROTO_IPV6,so.IPV6_V6ONLY,0 if name=='mapped' else 1)
   sock.bind((ip,0));sock.listen(2);port=sock.getsockname()[1]
   file=P('/proc/net/tcp6' if ':'in ip else '/proc/net/tcp')
   entries=[l.split()[1] for l in file.read_text().splitlines() if ':%04X '%port in l]
   write('listeners',name=name,port=port,entries=entries)
   view=checkdraft('open.'+name,{'socks_port':str(port)})
   check('listen.'+name,view.get('socks_listener'),want)
   if want=='ok':
    with so.create_connection(('127.0.0.1',port),2) as test:
     conn,_=sock.accept();conn.close()
  view=checkdraft('closed.'+name,{'socks_port':str(port)})
  check('listen.closed.'+name,view.get('socks_listener'),'warning')
if __name__=='__main__':
 assert P('/etc/pgvm-fixture').exists()and P('/.proxy-guard-test-root').exists()and not run('ip','route','show','default')
 before=cfg.read_bytes()
 original=json.loads(run('ubus','-S','call','uci','get','{"config":"proxy_guard","section":"main"}'))['values']
 original.update(enabled='1',mode='monitor',proxy_ports=['1070'],dns_ports=['53'],udp_check='0',targets=['https://one.test/health|204','https://two.test/health|204'])
 for k in list(original):
  if k.startswith('.'):del original[k]
 (O/'draft-base.json').write_text(json.dumps(original))
 event('inputs-start',wall=time.time());matrix();listener()
 check('no-save',cfg.read_bytes()==before)
 event('inputs-end',wall=time.time())

