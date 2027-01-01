if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v11'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

def events(p):return [json.loads(l)for l in p.read_bytes().splitlines()]
j,e,m=next((r,e,m)for r,e,m in campaign('compat',False) if r['job']=='compat/031')
assert j['firmware']=='im25' and j['parameters']=='ocr web' and j['passed']=='False'
a=read(e/'pg-integration-result.json')
assert a['ok'] is False and len(a['checks'])==37
assert 'authenticated SOCKS checks survive disabled service monitor' in a['checks'][-1]
assert 'authenticated SOCKS and IPv4/IPv6 TCP/UDP remain usable with service monitoring off' in a['error']
assert '{"tcp4": true, "udp4": false, "tcp6": true, "udp6": true}' in a['error']
state=events(e/'pg-native-status-history.jsonl')[-1]
assert state['status']['enforcement']=='allowing' and state['status']['phase']=='healthy' and not state['status'].get('fast_watch')
f=e/'pg-native-flow-history.jsonl';latest=events(f)[-16:]
udp4=[r for r in latest if r['name']=='udp4']
assert [r['event']for r in udp4]==['connecting','connected','sending','error'] and udp4[-1]['error']=='timed out'
assert all(r['ok'] for r in latest if r['event']=='received') and len({r['name']for r in latest if r['event']=='received'})==3
log=e/'openclash.log'
import datetime
matches=[]
for line in log.read_text(errors='replace').splitlines():
 if '[UDP] 10.77.0.2:' not in line or ':23456 match Match using offline-fixture' not in line:continue
 hit=re.search('time="([^"]+)"',line)
 if not hit:continue
 t=datetime.datetime.fromisoformat(hit[1]).timestamp()
 if abs(t-udp4[-2]['wall'])<.2:matches.append(round((t-udp4[-2]['wall'])*1000,3))
assert len(matches)==1
raw=dict(job=j['job'],case=m['combo'],firmware=m['fw'],mode=m['mode'],run=m['id'],finished_checks=len(a['checks']),final_display='allowing',tcp4=True,tcp6=True,udp6=True,udp4=False,UDP4_client_log_after_send_ms=matches[0],observed_deadline_s=round(udp4[-1]['uptime']-udp4[-2]['uptime'],3),flow_sha256=sha(f),test_sha256=sha(e/'pg-integration-result.json'),log_sha256=sha(log))
rr,dd,mm=next(campaign("ocrAlternate",False))
alt=read(dd/'pg-integration-result.json')
assert rr['passed']=='False' and mm['server']=='sing-box'
assert not alt["ok"] and len(alt["checks"])==8 and 'before enabling protection' in alt["checks"][-1]
assert 'pre-existing TCP/UDP and IPv4/IPv6 forwarding works {"tcp4": false, "udp4": true, "tcp6": true, "udp6": true}' in alt["error"]
lc=dd/'openclash.log'
assert re.search(r'\[TCP\] 10.77.0.2:[0-9]+ --> [a-f0-9]{12}\.proxy-guard-fixture\.example\.com:23456',lc.read_text(errors='replace'))
assert all('proxy-guard-fixture.example' not in f.read_text() for f in (w/'bin/ocr_alt11.py',w/'bin/ocr_dns11.py'))
assert '"type":"udp","server":"9.9.9.9"' in (w/'bin/ocr_dns11.py').read_text()
baseline=dict(job=rr['job'],run=mm['id'],peer=mm['server'],before_enabling=True,completed_checks=len(alt['checks']),fixed_hosts_only=True,dynamic_dns_query_observed=True,tcp4=False,test_sha256=sha(dd/'pg-integration-result.json'),client_log_sha256=sha(lc),original_fixture_sha256=sha(w/'bin/ocr_alt11.py'),revised_fixture_sha256=sha(w/'bin/ocr_dns11.py'))
rechecks=[]
for k in ('clientRetryOcr','ocrDns'):
 for r,e,t in campaign(k,False):
  v=read(e/'pg-integration-result.json')
  assert (m['fw'],m['base'],m['transport'],m['mode'],m['combo'])==(t['fw'],t['base'],t['transport'],t['mode'],t['combo'])
  assert (t.get('server')=='sing-box')==(k=='ocrDns')
  assert v['ok'] and r['passed']=='True'and len(v['checks'])==38
  assert 'remain usable with service monitoring off' in v['checks'][-1] and json.loads(v['checks'][-1].split('off ')[1])==dict.fromkeys(['tcp4','tcp6','udp4','udp6'],True)
  rechecks.append(dict(job=r['job'],run=t['id'],peer=t.get('server','original'),checks=len(v['checks']),test_sha256=sha(e/'pg-integration-result.json')))
print('client receipt',matches,'retests',len(rechecks))
if not os.getenv('INTERIM'):
 assert len(rechecks)==3
 save('openclash-observation',dict(initial=raw,alternate_setup=baseline,checks=rechecks))
