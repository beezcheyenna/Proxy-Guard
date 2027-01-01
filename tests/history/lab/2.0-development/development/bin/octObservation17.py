if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v13'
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
def lines(f):return list(map(json.loads,f.read_bytes().splitlines()))
def counters(info):return [i['packets'] for key in ('decision','reply_decision')for i in info['permit']['counters'][key]]
def case(info):return [i['reason'] for key in ('decision','reply_decision')for i in info['permit']['counters'][key]]
original='compat/071'
m,d=get(original)
assert m['test_rc']==1 and not m['ok'] and not m.get('server') and (d/'backend.log').read_text().startswith('Xray ')
f=d/'pg-integration-result.json';first=read(f)
assert not first['ok']and len(first['checks'])==21 and first['checks'][-1]=='successful real checks restore access into sensitive monitoring'
assert 'new TCP/UDP IPv4/IPv6 connections work after release' in first['error']
live=lines(d/'pg-native-status-history.jsonl')[-1]
st=live['status']
assert st['phase']=='healthy' and st['enforcement']=='allowing' and st['permit']['verified']
assert st['fast_watch']['gate_ok'] and not st['fast_watch']['holding'] and st['supervision']['restart_count']==0
events=lines(d/'pg-native-flow-history.jsonl');pid=events[-1]['pid']
last=[z for z in events if z['pid']==pid]
assert len(last)==16 and len({(x['event'],x['name'])for x in last})==16
assert {v['name']for v in last if v['event']=='received'and v['ok']}=={'tcp4','tcp6','udp4'}
steps={q['event']:q for q in last if q['name']=='udp6'}
target=steps['connecting'];sent=steps['sending'];error=steps['error']
assert 0<sent['uptime']-live['observed_monotonic']<.5
assert error['error']=='timed out'and 2.9<error['uptime']-sent['uptime']<3.2
src,sp=target['local'][:2];dst,dp=target['remote'][:2]
message=f'[UDP] [{src}]:{sp} --> [{dst}]:{dp} match Match using offline-fixture'
found=[l for l in (d/'openclash.log').read_text().splitlines()if message in l]
assert len(found)==1
seen=datetime.fromisoformat(found[0].split('"')[1].replace('Z','+00:00')).timestamp()
assert -.015<seen-sent['wall']<.1
rules=(d/'rules.txt').read_text()
post=re.findall(r'counter packets ([0-9]+) bytes [0-9]+ drop comment "proxy-guard:([^"]+)"',rules)
assert [k for c,k in post]==case(st)==['services','permit','services','permit']
assert counters(st)==[int(c)for c,k in post]==[24,0,1,0]
after=read(d/'runtime/status.json');fast=read(d/'runtime/fast.json')
assert after['phase']=='healthy' and after['last_probe_ok']and fast['gate_ok']and not fast['holding'] and st['fast_generation']==fast['generation']
assert error['uptime']<=fast['updated_uptime']+1 and read(d/'runtime/supervision.json')['restart_count']==0
host=[json.loads(y)for y in (w/'logs/loadtest17.jsonl').read_bytes().splitlines(keepends=True)if y.endswith(b'\n')]
cpu=[]
for a,b in zip(host,host[1:]):
 if a['utc']<error['wall'] and b['utc']>=sent['wall']:
  c=[y-x for x,y in zip(a['cpu'],b['cpu'])]
  cpu.append(round(100*(1-(c[3]+c[4]+c[7])/sum(c)),2))
assert len(cpu)>=3
print('oct',len(first['checks']),round((seen-sent['wall'])*1000,2),counters(st),cpu)
case_data=dict(job=original,run=m['id'],passed_before_error=len(first['checks']),client_event_after_send_ms=round((seen-sent['wall'])*1000,2),udp6_result=error['error'],duration_ms=round((error['uptime']-sent['uptime'])*1000,2),successful_protocols=['tcp4','tcp6','udp4'],counter_order=case(st),counters_before=counters(st),counters_after=[int(c)for c,k in post],sampled_cpu_during_wait_pct=cpu,service_lease_remaining_before_s=st['fast_watch']['permit_remaining'],firewall_lease_remaining_before_s=st['permit']['remaining_seconds'],monitor_generation_same=True,automatic_restarts=0,confirmed_origin=False,scope='The source and destination ports match the OpenClash client log after release. No observed change in either direction of the Proxy Guard drop counters. The source of the lost response remains unconfirmed.',hashes={k:sha(d/k)for k in ['pg-integration-result.json','pg-native-status-history.jsonl','pg-native-flow-history.jsonl','runtime/status.json','runtime/fast.json','openclash.log','rules.txt','runtime/supervision.json']})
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
 bad_servers.append(dict(job=key,vm=vm['id'],status='disabled',reason='offline host list lacked generated fixture name',backend_log_sha256=sha(folder/'backend.log'),status_sha256=sha(folder/'runtime/status.json'),test_result_sha256=sha(folder/'pg-integration-result.json'),rules_sha256=sha(folder/'rules.txt')))
if partial:quit()
proof=[]
for kind in ['clientRetryOwOct','octMapped']:
 for i in range(2):
  name=kind+'/%03d'%i
  v,e=get(name)
  assert v['ok']and v['test_rc']==0 and v['created']>m['end']
  result=read(e/'pg-integration-result.json')
  assert result['ok']and len(result['checks'])==38
  assert result['checks'][20]==first['checks'][20] and 'connections work after release' in result['checks'][21]
  assert all(json.loads(result['checks'][21].split('release ',1)[1]).values())
  if kind=='octMapped':
   assert v['lab_dns']=='fixture-udp' and 'NXDOMAIN' not in (e/'backend.log').read_text()
   assert v['server']=='sing-box' and v['server_rc']==v['server_package_rc']==0
   assert 'Xray ' not in (e/'backend.log').read_text()
  else:assert not v.get('server')and (e/'backend.log').read_text().startswith('Xray ')
  proof.append(dict(job=name,run=v['id'],server=v.get('server','original'),checks=len(result['checks']),result_sha256=sha(e/'pg-integration-result.json')))
assert set(read(dest/'rerun-findings.json')[original]['comparisons'].split())=={z['job']for z in proof if z['server']=='original'}
assert len({z['run']for z in proof})==4
for v in bad_servers:
 assert set(read(dest/'rerun-findings.json')[v['job']]['comparisons'].split())=={z['job']for z in proof if z['server']=='sing-box'}
table('oct-setup-observations',bad_servers)
table('oct-forwarding-retests',proof)
save('oct-forwarding-observation',case_data)
print('controls',len(proof),sum(v['checks']for v in proof))
