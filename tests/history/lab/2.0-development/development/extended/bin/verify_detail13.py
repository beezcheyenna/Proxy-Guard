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
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

import itertools
result=[];observed=set()
for series in ['regression','udpSecond','udpSteps']:
 for r,e,m in campaign(series,False):
  if r['test']!='udp_detail':continue
  assert r['passed']=='True'
  assert m['ok'] and m['stopped'] and m['status']==0 and m['kvm']['enabled']
  fw=m['fw'];combo=m['combo'];mode=m['mode']
  key=(fw,combo,mode)
  assert key not in observed
  observed.add(key)
  if series=='udpSteps':
   assert mode in ('public','web') and m['server']=='sing-box'
   lab=w/'opt/pg13'/('udp-web2.py' if mode=='web' else 'udp-public.py')
   assert sha(lab)==m['tester_sha256']
  else:
   assert combo=='pwx' and mode=='public'
   lab=P(os.environ['VROOT'])/'base/udp-check.raw'
  f=e/'udp-detail.json';v=read(f)
  phases=[v[k]for k in ('baseline','failed','restored')]
  assert v['udp_in_probe']
  assert [t['enforcement']for t in phases]==['allowing','blocked','allowing']
  assert [t['last_probe_ok']for t in phases]==[True,False,True]
  assert [t['udp_probe']['code']for t in phases]==['passed','udp_reply','passed']
  assert all(t['udp_probe']['round']==t['last_probe_id'] for t in phases)
  assert phases[0]['last_probe_id']<phases[1]['last_probe_id']<phases[2]['last_probe_id']
  failed=phases[1];udp=failed['udp_probe']
  assert not udp['ok'] and udp['timed_out'] and udp['attempts']==2
  assert failed['exit_check']['enabled'] and failed['exit_check']['ok'] and udp['https_uptime']>0
  if mode=='public':assert failed['hb']
  else:assert all(v['web_ok'] and len(v['web_targets'])==2 and all(p['ok'] and p['http_code']==204 and p['curl_code']==0 for p in v['web_targets']) for v in phases)
  probe=[t['details']for t in v['events']if t.get('event')=='probe'and t['details'].get('probe')==failed['last_probe_id']]
  assert probe and any(p['udp_attempts']==2 and p['udp_timeout'] and p['udp_code']=='udp_reply' and not p['probe_ok']for p in probe)
  hits=int(re.search(r'udp dport 53 counter packets ([0-9]+)',(e/'udp-packets.txt').read_text())[1]);assert hits>=2
  result.append(dict(job=r['job'],firmware=fw,combo=combo,mode=mode,independent_https=True,exit_passed=True,udp_blocked=True,restored=True,retries=udp['attempts']-1,packets=hits,failure_ms=udp['milliseconds'],evidence_sha256=sha(f),test_or_volume_sha256=sha(lab)))
assert observed==set(itertools.product(['ow24','ow25'],['pws','p2s'],['public','web']))|{('ow24','pwx','public'),('ow25','pwx','public')}
assert len(csvs('udp-retries'))==24
table('udp-state-transitions',result)
print(len(result),'end-to-end UDP failure and recovery cases')
