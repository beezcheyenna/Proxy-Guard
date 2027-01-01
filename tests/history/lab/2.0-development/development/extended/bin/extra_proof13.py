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

checks=[];runs=[]
for n in ['procdRecheck','applyControl']:
 for r,dd,mm in campaign(n):
  assert read(dd/'setup/complete.json')['ok']
  file=dd/'procd/complete.json';probe=read(file)
  assert probe['ok'] and probe['original_configuration_restored'] and len(probe['cycles'])==8
  if n=='applyControl':
   assert mm['setup_control_sha256']==sha(w/'opt/proto/setupguard11.py')
   f=dd/'setup/collision.json';record=read(f)
   assert record['error']=='setup_transaction_busy' and all(record[k]is True for k in ['confirmed_unchanged','draft_unchanged','enabled_still_off','uncommitted','same_session_retry_confirmed'])
   checks.append(dict(job=r['job'],run=r['run'],firmware=r['firmware'],**record,cycles=8,setup_sha256=sha(f),recovery_sha256=sha(file),test_sha256=mm['setup_control_sha256']))
  else:
   assert mm['fw']=='ow25' and mm['combo']=='pwx'
   runs.append(r['job'])
assert len(runs)==len(checks)==2 and {r['firmware'] for r in checks}=={'ow24','ow25'}
table('settings-contention',checks)
pin=[]
failed_setup=[]
for n in ('pinRecheck','trojanPinned','pinRecovery','pinReplacement'):
 for r,dd,mm in campaign(n,False):
  if r['job']=='trojanPinned/000':
   assert r['passed']=='False' and not mm['ok'] and mm['transport']=='trojan' and mm['failure_phase']=='client-start'
   assert r['firmware']=='ow24' and mm['mode']=='web' and mm['client-start_rc']==1
   assert mm['powered_off'] and mm['stopped'] and mm['status']==0 and mm['kvm']['enabled']
   detail=dd/'client-start.log'
   assert "UnboundLocalError: cannot access local variable 'ssl'" in detail.read_text()
   assert not (dd/'test.log').exists() and not (dd/'pg-integration-result.json').exists()
   old=w/'bin/first14-trojan12.py';updated=w/'bin/trojan12.py'
   assert sha(old)=='a2eb4d6c4ec126bdd92d2ca6dce7835e397d3ed6e30a7eb7f4fcd9917b491834'
   assert sha(updated)==sha(w/'bin/trojan14.py')=='2c876e86a015ecc1f65700d4d674fb06e996e4cc95e49332462a8e2456edc626'
   assert old.read_text().replace("in ('v12','v13'):","in ('v12','v13','v14'):")==updated.read_text()
   failed_setup.append(dict(job=r['job'],run=r['run'],before_test=True,old_driver_sha256=sha(old),driver_sha256=sha(updated),configuration_sha256=sha(detail)))
   continue
  assert r['passed']=='True' and mm['transport']=='trojan'
  assert mm['pinned_fixture']=='stock'
  f=dd/'pg-integration-result.json'
  assert read(f)['ok'] and 'INFO private Trojan certificate SHA256' in (dd/'client-start.log').read_text()
  assert 'PASS current fixture pins the certificate' in (dd/'prep-fixture.log').read_text()
  pin.append(dict(job=r['job'],run=r['run'],firmware=mm['fw'],mode=mm['mode'],checks=len(read(f)['checks']),fixture_pin_observed=True,outcome_sha256=sha(f),configuration_sha256=sha(dd/'client-start.log')))
assert len(pin)==6 and len({(r['mode'],r['firmware'])for r in pin})==4
assert len(failed_setup)==1 and len([z for z in pin if z['firmware']=='ow24' and z['mode']=='web'])==3
test=w/'src/tests/native_client_fixture.py'
assert sha(test)==sha(w/'build/media-24-v14/tests/native_client_fixture.py')
assert 'import ssl,hashlib' not in test.read_text()
table('pinned-fixture',pin)
table('pinned-fixture-initial',failed_setup)
checked=[]
for r,e,m in campaign('legacyRecheck'):
 s=(e/'test.log').read_text()
 assert 'PASS real transaction confirmed' in s and 'PASS interface apply events cannot mask a stopped daemon heartbeat' in s and 'PASS legacy VM assertions native016_heartbeat 1' in s
 checked.append(r['job'])
assert len(checked)==3

checks=[]
for row,d,m in campaign('exitRepeat'):
 r=read(d/'exit/complete.json')
 assert r['ok'] and len(r['checks'])==44 and r['cloudflare_not_contacted'] and r['original_configuration_restored'] and r['real_https_and_socks']
 assert m['tester_sha256']==sha(w/'src/tests/native_exit_fallback.py')
 checks.append(row['job'])
assert len(checks)==2

client_checks=[]
for r,d,m in [*campaign('clientRetryOcr'),*campaign('ocrDns')]:
 f=d/'pg-integration-result.json'
 v=read(f)
 assert v['ok'] and len(v['checks'])==38 and m['fw']=='im25' and m['combo']=='ocr' and m['mode']=='web'
 assert (m.get('server')=='sing-box')==r['job'].startswith('ocrDns/')
 assert 'remain usable with service monitoring off' in v['checks'][-1] and json.loads(v['checks'][-1].split('off ')[1])==dict.fromkeys(['tcp4','tcp6','udp4','udp6'],True)
 client_checks.append(dict(job=r['job'],checks=len(v['checks']),record_sha256=sha(f)))
assert len(client_checks)==3
retention=[]
for r,e,m in campaign('pressure'):
 f=e/'tun-cache.json';a=read(f);assert a==dict(epochs=1024, retained=1, after_close=0, scans=1027)
 retention.append(dict(job=r['job'],run=r['run'],firmware=m['fw'],**a,test_sha256=m['tester_sha256'],cache_sha256=sha(f)))
 assert m['tester_sha256']==sha(w/'src/tests/native_listener_pressure.py')
 assert 'PASS scoped socket lookup retains both shared listeners' in (e/'test.log').read_text()
assert len(list(campaign('pressure')))==len(retention)==6
table('tun-installed',retention)
controls=[]
for r,e,m in campaign('life'):
 if m['test']!='package_replacement':continue
 assert r['passed']=='True' and m['ok'] and m['powered_off'] and m['stopped']
 controls.append(dict(job=r['job'],fw=r['firmware'],log_sha256=sha(e/'test.log')))
assert len(controls)==6
save('extra-audit',dict(protocol_pinned=len(pin),setup_busy_recoveries=2,legacy_heartbeat=checked,exit_checks=checks,web_repetitions=client_checks,shared_listener_trials=6,https_ready_package_replacements=controls))
print('verified optional controls and repeat checks',len(controls))
