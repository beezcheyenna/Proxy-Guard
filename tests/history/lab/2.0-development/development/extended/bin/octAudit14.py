if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
from datetime import datetime
partial=os.environ.get('INTERIM')=='1'
def get(name):
 k,j=name.split('/')
 a=read(o/'campaigns'/k/'progress.json')[int(j)]
 assert a['index']==int(j) and a['args']==['ow24','client_guard','oct','web']
 f=o/'runs'/a['ref']/'manifest.json';v=read(f)
 assert v['kvm']['enabled'] and v['stopped'] and v['powered_off'] and v['status']==0
 assert [v[q]for q in ('fw','test','combo','mode','transport')]==['ow24','client_guard','oct','web','socks']
 assert v['ok']==(a['state']=='passed')
 return v,f.parent/'evidence'
endpoints=[]
bad_servers=[]
for i in range(2):
 key='octControl/%03d'%i
 vm,folder=get(key)
 assert not vm['ok'] and vm['server']=='sing-box'and vm['server_rc']==vm['server_package_rc']==0
 state=read(folder/'runtime/status.json')
 assert state['phase']=='disabled'and not state['enabled']and not state['blocked']
 assert 'proxy-guard:' not in (folder/'rules.txt').read_text()
 result=read(folder/'pg-integration-result.json')
 assert vm['test_rc']==1 and not result['ok'] and len(result['checks'])==8
 assert 'pre-existing TCP/UDP and IPv4/IPv6 forwarding works' in result['error']
 assert json.loads(result['error'].split('forwarding works ',1)[1])==dict(tcp4=False,udp4=True,tcp6=True,udp6=True)
 err=(folder/'backend.log').read_text()
 failed=re.findall(r'lookup ([a-f0-9]+[.]proxy-guard-fixture[.]example[.]com): .*NXDOMAIN',err)
 assert len(failed)>=1 and any((host+':23456')in(folder/'openclash.log').read_text()for host in failed)
 assert not vm.get('lab_dns') and not (folder/'pg-native-status-history.jsonl').stat().st_size
 endpoints.append(vm['end'])
 bad_servers.append(dict(job=key,vm=vm['id'],status='disabled',reason='offline host list lacked generated fixture name',backend_log_sha256=sha(folder/'backend.log'),status_sha256=sha(folder/'runtime/status.json'),test_result_sha256=sha(folder/'pg-integration-result.json'),rules_sha256=sha(folder/'rules.txt')))
print('unmapped baseline',len(bad_servers))
if partial:quit()
proof=[]
for kind in ['clientRetryOwOct','octMapped']:
 for i in range(2):
  name=kind+'/%03d'%i
  v,e=get(name)
  assert v['ok']and v['test_rc']==0 and v['kvm']['enabled']
  result=read(e/'pg-integration-result.json')
  assert result['ok']and len(result['checks'])==38
  assert 'connections work after release' in result['checks'][21] and 'successful real checks restore access' in result['checks'][20]
  assert all(json.loads(result['checks'][21].split('release ',1)[1]).values())
  if kind=='octMapped':
   assert v['start']>max(endpoints)
   assert v['lab_dns']=='fixture-udp' and 'NXDOMAIN' not in (e/'backend.log').read_text()
   assert v['server']=='sing-box' and v['server_rc']==v['server_package_rc']==0
   assert 'Xray ' not in (e/'backend.log').read_text()
  else:assert not v.get('server')and (e/'backend.log').read_text().startswith('Xray ')
  proof.append(dict(job=name,run=v['id'],server=v.get('server','original'),checks=len(result['checks']),result_sha256=sha(e/'pg-integration-result.json')))
assert len({z['run']for z in proof})==4
for v in bad_servers:
 assert set(read(dest/'rerun-findings.json')[v['job']]['comparisons'].split())=={z['job']for z in proof if z['server']=='sing-box'}
table('oct-setup-observations',bad_servers)
table('oct-forwarding-retests',proof)
save('oct-forwarding-observation',dict(disabled_unmapped_controls=len(bad_servers),mapped_successes=2,original_endpoint_successes=2,checks=sum(v['checks']for v in proof)))
print('controls',len(proof),sum(v['checks']for v in proof))
