if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,hashlib,json,csv,collections,re
w=P(os.environ['W']);o=P(os.environ['out']);d=o/'results'
assert w==P.cwd() and o.parent.parent==w
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def read(f):return json.loads(f.read_bytes())
def write(n,v):(d/(n+'.json')).write_text(json.dumps(v,indent=1,ensure_ascii=False)+'\n')
def table(n,v):
 with (d/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as h:
  c=csv.DictWriter(h,list(v[0]));c.writeheader();c.writerows(v)
def passed(name,location=o,count=None):
 l=read(location/'campaigns'/name/'progress.json')
 if count:assert len(l)==count
 for r in l:
  if r['state']!='passed':continue
  a=location/'runs'/r['ref'];m=read(a/'manifest.json')
  assert m['kvm']['enabled'] and m['powered_off'] and m['stopped'] and m['status']==0 and m['ok'] and not any(m.get(k)for k in ['error','capture_error','export_error'])
  yield r,m,a/'evidence'
proof=[]
for r,m,e in passed('reboots',o,8):
 f=e/'boot-recovery.json';t=read(f);state=t['checkpoint']['checkpoint']
 before=read(o/'runs'/m['prior']/'manifest.json')
 assert t['ok'] and t['boot']!=t['checkpoint']['initial_boot'] and before.get('intentional_hard_stop') and before.get('stopped') and not before.get('powered_off')
 assert t['setup']['phase']==('confirmed'if state=='confirmed_decision'else'rolled_back')and t['enforcement']=='off'
 proof.append(dict(firmware=m['fw'],scenario=state,decision=t['setup']['phase'],after=t['enforcement'],prior=m['prior'],run=r['ref'],boot_changed=True,proof_sha256=sha(f)))
assert len(proof)==8;table('interrupted-updates',proof)
protocol=[];rich=[]
def record(fw,mode,proto,kind,n,file,run):
 assert file.stat().st_size>0
 protocol.append(dict(firmware=fw,mode=mode,protocol=proto,test=kind,run=run,checks=n,result='passed',evidence_sha256=sha(file)))
for r,m,e in passed('shadowCheck',o,2):
 f=e/'shadow-guard/complete.json';t=read(f)
 assert t['ok'] and t['mode']==m['mode'] and len(t['checks'])==7
 for phase,ok in (('healthy',True),('peer_down',False),('restored',True)):
  s=read(f.parent/(phase+'.json'))
  assert s['status']['enforcement']==('allowing'if ok else'blocked') and len(s['paths'])==4 and all(y==ok for y in s['paths'].values())
 record(m['fw'],m['mode'],'ShadowTLS v3','verified sing-box SOCKS listener with isolated ShadowTLS server',7,f,r['ref'])
for r,m,e in passed('protocols',o,4):
 task=r['args'][1]
 if task=='shadow_stock':
  c=e/'shadow-stock-result.json';f=read(c)
  assert 'PASS same private ShadowTLS server works with verified sing-box' in(e/'test.log').read_text()
  assert f['outcome']=='certificate_rejected' and 'alert' in f['tls_alerts'].lower()
  write('shadow-control',dict(version=f['version'],fixture='private certificate authority',client=f['outcome'],reference='same isolated service reachable with sing-box',run=r['ref'],proof_sha256=sha(c)))
 if task=='protocol_quick':
  f=(e/'test.log').read_text();assert all('PASS peer roundtrip '+k+' 'in f for k in ['hy','ss','naive','naive-quic'])
 if task=='protocol_matrix':
  f=e/'pg-acceptance/candidate8-protocol/complete.json'
  u=read(f);assert u['ok'] and set(u['cases'])=={'hy','ss','naive','naive-quic'}
  for k,t in u['cases'].items():
   assert t['ok']and t['checks']>=33 and not t['error']
   record(m['fw'],m['mode'],{'hy':'Hysteria2','ss':'Shadowsocks Rust','naive':'Naive','naive-quic':'Naive QUIC'}[k],'client supported paths and recovery',t['checks'],f,r['ref'])
assert len(protocol)==10
for r,m,e in passed('stockTrust',o,1):
 c=e/'shadow-stock-result.json';f=read(c)
 log=(e/'test.log').read_text()
 assert log.count('peer.crt: OK')==2 and 'PASS same private ShadowTLS server works with verified sing-box' in log
 assert f['outcome']=='certificate_rejected' and 'alert' in f['tls_alerts'].lower()
 prior=read(d/'shadow-control.json')
 assert prior['version']==f['version'] and prior['client']==f['outcome']
 prior['explicit_trust_test']=dict(run=r['ref'],isolated_CA_file=True,openssl_chain_and_host=True,openssl_system_chain_and_host=True,SSL_CERT_FILE=True,SSL_CERT_DIR=True,refused_by_stock_client=True,openssl_and_test_sha256=sha(e/'test.log'),evidence_sha256=sha(c))
 write('shadow-control',prior)
for r,m,e in passed('wireProtocols',o,12):
 task=r['args'][1];kind=task.removeprefix('wire_')
 assert kind in ('vless','vmess','trojan') and m['transport']==kind
 f=e/'pg-integration-result.json';v=read(f)
 assert v['ok'] and len(v['checks'])>30 and v['case']=='pwx'
 assert 'actual offline wire protocol '+kind in (e/'client-start.log').read_text()
 record(m['fw'],m['mode'],kind,'PassWall protected paths and recovery',len(v['checks']),f,r['ref'])
assert len(protocol)==22;table('protocols',protocol)
for r,m,e in passed('finalMatrix',o,2):
 base=e/'pg-acceptance/candidate8-matrix'
 f=base/'complete.json';v=read(f)
 assert v['ok'] and [t['case']for t in v['cases']]==['ocr','oct'] and all(t['checks']>=30 and not t['error'] and t['ok']for t in v['cases'])
 packet=base/'ocr/private-packets.json';capture=read(packet);counts={k:r['packets']for k,r in capture['interfaces'].items()}
 assert sum(counts.values())>0
 runs=[read(base/t/'complete.json')for t in ('ocr','oct')]
 assert len(set(v['boot_id']for v in runs))==1 and all(t['process_rc']==0 for t in runs)
 rich.append(dict(firmware=m['fw'],mode=m['mode'],run=m['id'],checks=[i['checks'] for i in v['cases']],single_boot=True,packets=counts,packet_log_sha256=sha(packet),matrix_sha256=sha(f)))
assert len(rich)==2;write('client-switch',rich)
print('reboot',len(proof),'protocol cases',len(protocol),'checks',sum(t['checks']for t in protocol),'matrix',len(rich))
