#!/usr/bin/python3
"""Extra loopback peers for disposable OpenWrt VMs only."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,time,json,subprocess as sp,ssl,socket,threading,traceback
from pathlib import Path as P
sys.path.insert(0,'/tmp')
import netlab
class h:
 D=netlab.D
 @staticmethod
 def cmd(*args,**kw):
  args=list(map(str,args))
  return sp.run(args,text=True,capture_output=True,check=kw.pop('check',True),**kw)
 @staticmethod
 def commit_options(v,_):
  e={k.split('.',1)[1]:z for k,z in v.items()}
  e['@global_delay[0].start_daemon']='1'
  netlab.uci(e,'passwall')

assert os.geteuid()==0 and P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists()
O=P('/mnt/out');assert O.is_mount()
D=P('/tmp/pg-native-protocols');D.mkdir(exist_ok=True)
F=h.D
S=O/'protocol-services';S.mkdir(exist_ok=True)
addr='10.88.0.2'
testpwd='offline-only-secret'
cmd=h.cmd
def write(p,v):p.write_text(v if isinstance(v,str)else json.dumps(v,indent=1));p.chmod(0o600);return str(p)
def private():
 assert 'labwan'in cmd('ip','netns','list').stdout
 assert '9.9.9.9'in cmd('ip','netns','exec','labwan','ip','address','show','lo').stdout
 for a in ['-4','-6']:
  assert not cmd('ip','netns','exec','labwan','ip',a,'route','list','default').stdout.strip()
  for line in cmd('ip',a,'route','list','default').stdout.splitlines():assert 'wqa'in line
def issue(host='edge.test'):
 cert=str(D/'peer.crt');key=str(D/'peer.key');req=str(D/'peer.csr')
 cmd('openssl','req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-subj','/CN='+host,'-keyout',key,'-out',req)
 ex=write(D/'peer.ext','subjectAltName=IP:10.88.0.2,DNS:'+host+'\nbasicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n')
 cmd('openssl','x509','-req','-in',req,'-CA',str(F/'local.crt'),'-CAkey',str(F/'local.key'),'-set_serial','7978','-days','2','-extfile',ex,'-out',cert)
 cmd('openssl','verify','-CAfile',str(F/'local.crt'),cert)
 return cert,key
def start(name,args,wan=True):
 path=S/(name+'.log')
 with path.open('ab')as f:
  proc=sp.Popen((['ip','netns','exec','labwan'] if wan else [])+args,stdin=sp.DEVNULL,stdout=f,stderr=sp.STDOUT,start_new_session=True)
 time.sleep(.6)
 assert proc.poll()is None,(name,path.read_text(errors='replace')[-500:])
 return proc
def announce(procs):
 time.sleep(2)
 for name,proc in procs.items():
  assert proc.poll()is None,(name,(S/(name+'.log')).read_text(errors='replace')[-400:])
 ids={k:p.pid for k,p in procs.items()}; write(D/'pids.json',ids)
 (S/'servers.json').write_text(json.dumps(ids))
 print('PASS live private peers',list(ids))
def nameservice():
 r=P('/etc/netns/labwan');r.mkdir(parents=True,exist_ok=True)
 (r/'resolv.conf').write_text('nameserver 9.9.9.9\noptions attempts:1 timeout:1\n')
 (r/'hosts').write_text('127.0.0.1 localhost\n9.9.9.9 one.test www.gstatic.com api.ipify.org 4.ident.me connectivity-check.ubuntu.com hb.pghb.app www.cloudflare.com api64.ipify.org www.google.com\n9.9.9.10 two.test\n')
def protocols():
 private();nameservice()
 cert,key=issue()
 a=write(D/'hy.json',dict(listen=addr+':18440',tls=dict(cert=cert,key=key),auth={'type':'password','password':testpwd},resolver={'type':'udp','udp':{'addr':'9.9.9.9:53','timeout':'2s'}}))
 ss=write(D/'ss.json',{'server':addr,'server_port':18441,'method':'aes-128-gcm','password':testpwd,'mode':'tcp_and_udp'})
 conf=write(D/'Caddyfile','''{
 admin off
 auto_https off
 order forward_proxy first
}
:18443 {
 bind 10.88.0.2
 tls '''+cert+' '+key+'''
 forward_proxy {
  basic_auth lab offline-only-secret
  acl {
   allow 9.9.9.9/32
   allow 9.9.9.10/32
   allow 2001:4860:99::9/128
   deny all
  }
 }
 respond 404
}
''')
 procs={}
 if sys.argv[3]=='ss':procs['ss']=start('ss',['/mnt/pg-protocol/ssserver','-c',ss])
 if sys.argv[3]=='hy':procs['hysteria']=start('hysteria',['/usr/bin/hysteria','server','-c',a])
 if sys.argv[3]=='naive':procs['naive']=start('naive',['/mnt/pg-protocol/caddy','run','--config',conf,'--adapter','caddyfile'])
 announce(procs)
def client(kind):
 private()
 assert kind in ['hy','ss','naive','naive-quic']
 naive=kind.startswith('naive')
 cmd('uci','-q','delete','passwall.fixture',check=False)
 v={'passwall.@global[0].enabled':'1','passwall.@global[0].node':'fixture','passwall.@global[0].node_socks_port':'1070',
   'passwall.@global[0].filter_proxy_ipv6':'0','passwall.@global[0].dns_mode':'tcp','passwall.@global[0].remote_dns':'9.9.9.9',
   'passwall.@global[0].use_direct_list':'0','passwall.@global[0].use_proxy_list':'0','passwall.@global[0].use_block_list':'0',
   'passwall.@global[0].use_gfw_list':'0','passwall.@global[0].chn_list':'proxy','passwall.@global_forwarding[0].use_nft':'1',
   'passwall.@global_forwarding[0].ipv6_tproxy':'0'if naive else'1','passwall.@global_forwarding[0].tcp_proxy_way':'redirect'if naive else'tproxy','passwall.@global_forwarding[0].tcp_redir_ports':'1:65535',
   'passwall.@global_forwarding[0].udp_redir_ports':'1:65535','passwall.@global_delay[0].start_delay':'0',
   'passwall.fixture':'nodes','passwall.fixture.remarks':'Offline '+kind,'passwall.fixture.address':addr}
 if kind=='hy':opts=dict(type='Hysteria2',port=18440,hysteria2_auth_password=testpwd,hysteria2_udp='1',tls_serverName='edge.test',tls_allowInsecure='0')
 elif kind=='ss':opts=dict(type='SS-Rust',port=18441,method='aes-128-gcm',password=testpwd)
 else:opts=dict(type='Naiveproxy',port=18443,username='lab',password=testpwd,protocol='quic' if kind=='naive-quic'else'https')
 v.update({'passwall.fixture.'+k:str(v)for k,v in opts.items()})
 h.commit_options(v,('passwall',))
 cmd('/etc/init.d/passwall','enable')
 cmd('/etc/init.d/passwall','restart',timeout=210)
 print('PASS upstream started',kind)
