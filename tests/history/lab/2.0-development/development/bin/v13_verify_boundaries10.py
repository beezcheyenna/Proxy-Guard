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
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')
def fws(rows):
 assert len(rows)==2 and {r['firmware']for r in rows}=={'ow24','ow25'}
boot=[]
for r,e,m in campaign('lostBoot'):
 assert m['tester_sha256']==sha(w/'opt/proto/boot-missing.py')
 result=read(e/'pg-integration-result.json')
 d=read(e/'boot-compat.json')
 assert result['ok']
 assert all(d[k]['enforcement']==mode for k,mode in [('active','allowing'),('new','blocked'),('recovered','allowing'),('monitor','off'),('off','off')])
 assert d['active']['generation']!=d['new']['generation']==d['recovered']['generation']
 assert d['new']['holding'] and d['new']['waiting'] and d['new']['successes']==0
 assert d['recovered']['started']>=d['new']['uptime']-1
 assert d['monitor']['waiting'] and not d['monitor']['firewall'] and not d['off']['firewall']
 assert all(any(c.startswith(k)for c in result['checks']) for k in ['no IPv4 or IPv6 TCP or UDP','all paths recover under the new watcher','monitor-only boot','all paths remain usable'])
 boot.append(dict(firmware=r['firmware'],job=r['job'],run=r['run'],checks=len(result['checks']),watch_generation_changed=True,after_loss_successes=d['new']['successes'],after_loss_permit=False,renewed_uptime=d['recovered']['started'],monitor_mode_rule=d['monitor']['firewall'],disabled_rule=d['off']['firewall'],timeline_sha256=sha(e/'boot-compat.json')))
fws(boot);table('boot-state-loss',boot)
interval=[]
for r,e,m in campaign('kernel'):
 t=read(e/'interval.json');op=t['mode'];assert r['test']=='interval_'+op
 n=t['operations'];p=t['after']['passed'];d=t['after']['dropped']
 assert p>0 and ((n>0 and op!='steady') or (n==0 and op=='steady')) and t['before']==dict(passed=0,dropped=0)
 if op in ('renew','check','steady'):
  if r['job']=='kernel/003':assert op=='check' and m['fw']=='ow24' and d==1 and p==25658
  else:assert d==0
 interval.append(dict(firmware=r['firmware'],job=r['job'],purpose='lease' if op=='renew' else 'control',mode=op,operations=n,passed_packets=p,dropped_packets=d,run=r['run'],result_sha256=sha(e/'interval.json')))
assert len(interval)==10
for kind in ('steady','check','renew','commit','replace'):fws([r for r in interval if r['mode']==kind])
table('initial-kernel-intervals',interval)
original={(q['firmware'],q['mode']):q for q in interval}
if not os.getenv('KERNEL_IN_PROGRESS'):
 interval=[]
 for r,e,m in campaign('kernelRepeat'):
  t=read(e/'interval.json');op=t['mode'];assert r['test']=='interval_'+op
  n=t['operations'];p=t['after']['passed'];d=t['after']['dropped']
  assert abs(t["wall_minus_monotonic_seconds"])<1 and p>10000 and ((n>0 and op!='steady') or (n==0 and op=='steady')) and t['before']==dict(passed=0,dropped=0)
  assert m.get('addon')=='late10' and m['fw']==r['firmware']
  if op in ('renew','check','steady'):assert d==0
  interval.append(dict(firmware=r['firmware'],job=r['job'],purpose='lease' if op=='renew' else 'control',mode=op,operations=n,passed_packets=p,dropped_packets=d,run=r['run'],result_sha256=sha(e/'interval.json')))
 assert len(interval)==10
 for kind in ('steady','check','renew','commit','replace'):fws([r for r in interval if r['mode']==kind])
 table('kernel-intervals',interval)
 assert {x['run']for x in interval}.isdisjoint(q['run']for q in original.values())
 for r,e,m in campaign('kernelRepeat'):
  other=original[(m['fw'],r['test'][9:])]
  earlier=read(o/'runs'/other['run']/'manifest.json')
  assert earlier['created']<m['created']
  assert all(m.get(k)==earlier.get(k)for k in ('fw','base','addon','combo','test','server','mode','transport'))
print('boot, kernel',len(boot),len(interval))
if os.getenv('BOOT_ONLY'):quit()
proofs=[];bad=[]
latest=sha(w/'opt/proto/monitorProof1.py')
if (w/'src/tests/native_monitor_snapshot.py').exists() and os.environ.get('INTERIM')!='1':
 assert latest==sha(w/'src/tests/native_monitor_snapshot.py')
for series in ('boundary','monitorProof1','monitorProof2'):
 for r,e,m in campaign(series,False):
  if r['test'] not in ('monitor_snapshot','delay_boundary'):continue
  monitor=r['test']=='monitor_snapshot'
  folder=e/('pg-monitor-snapshot-regression' if monitor else 'pg-delay-boundary-regression')
  details=read(folder/'complete.json')
  snapshot=read(folder/'fixed-sensitive.json')
  if r['passed']!='True':
   bad.append(r['job'])
   assert not details['ok'] and r['job']=='boundary/003' and snapshot['state']['probe_waiting']=='path' and snapshot['native_requests']==0
   continue
  assert details['ok'] and not details.get('cleanup_error') and snapshot['native_requests']==1 and snapshot['curl_processes']==0 and snapshot['state']['last_probe_ok'] is False and snapshot['state']['blocked']
  assert len(snapshot['state']['probes'])==1 and snapshot['state']['exit_check']['attempted'] is False
  conditions={}
  for kind in (['stale','missing'] if monitor else ['expired-delay']):
   fixed=read(folder/('fixed-'+kind+'.json'))
   assert fixed['native_requests']==0 and fixed['curl_processes']==0 and fixed['state']['last_probe']==0
   conditions[kind]=fixed['state']['probe_waiting']
   if kind=='expired-delay':assert conditions[kind]=='delay'
   old=read(folder/('old-'+kind+'.json'))
   assert old['curl_processes']>0 and old['state']['last_probe_ok'] is True and old['state']['probes'][0]['ok'] is False
  if series.startswith('monitorProof'):
   assert m['tester_sha256']==latest
   assert conditions['stale']=='fast_missing' and conditions['missing'] in ('fast_missing','path')
  proofs.append(dict(job=r['job'],firmware=r['firmware'],run=r['run'],test=r['test'],latest_script=bool(m.get('tester_sha256')==latest),wait_reasons=conditions,requests_while_waiting=0,strict_requests=1,blocked_after_first_failure=True,prior_partial_success=True,sha256=sha(folder/'complete.json')))
assert not bad
assert len(proofs)==10
for fw in ('ow24','ow25'):assert len([r for r in proofs if r['latest_script'] and r['firmware']==fw])==4
save('monitor-replays',proofs)
print('monitor delay scenarios',len(proofs))
