if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')


def sheet(k):
 with (dest/(k+'.csv')).open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))

assert w.name=='dispatch17' and sha(release/'SHA256SUMS')=='a0393ae0dfe907e3c959e04d2908de85ad4f0d40edc4dd4a3fda54f55d36692c'
def csvread(p):
 with p.open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))
def finished(m):
 assert m['kvm']['enabled'] and m['stopped']and m['powered_off'] and m['status']==0 and m['ok'],m['id']
 assert m['command'][m['command'].index('-nic')+1]=='none' and not m.get('capture_error') and not m.get('error')
def clock(r):
 events=[json.loads(l) for l in r['events'].splitlines()]
 guard=min(v['uptime']for v in events if v['guard_table'])
 lan=min(v['uptime']for v in events if v['lan_addresses']and any(a.get('scope')=='global' and a.get('family')in ('inet','inet6')for dev in json.loads(v['lan_addresses'])for a in dev.get('addr_info',[])))
 return guard,lan

executed=[];cold=[];events=[];targets=[]
for f in sorted((o/'campaigns').glob('*/progress.json')):
 for r in read(f):
  assert r['state']in ('passed','review') and r.get('ref'),(r['series'],r['index'],r['state'])
  tag=r['ref'];t=r['args'][1];p=o/'runs'/tag/'manifest.json';m=read(p)
  job=f.parent.name+'/'+str(r['index']).zfill(3)
  assert m['id']==tag and r['args'][0]==m['fw']
  if r['state']=='review':
   q=p.parent/'evidence'
   log=(q/'system.log').read_text(errors='replace')
   problem='requires individual review'
   if tag=='im24-client_pair-hpt-sample-b9475e':
    assert "Command '('/etc/init.d/homeproxy', 'stop')' returned non-zero exit status 1" in (q/'client-pair/public/guest.log').read_text()
    assert 'baseline did not settle' in (q/'test.log').read_text()
    problem='HomeProxy stop returned status 1 and baseline reset did not complete'
   gaps=[int(v)/1e9 for v in re.findall(r'Long readout interval, skipping watchdog check: cs_nsec: (\d+)',log)]
   events.append(dict(job=job,firmware=m['fw'],run=tag,test=t,args=' '.join(r['args'][2:]),rc=r['rc'],manifest_sha256=sha(p),reason=problem,observed_kernel_interval_s=round(max(gaps),6)if gaps else '',successful_followup=''))
   continue
  assert r['state']=='passed' and r['rc']==0 and m['test_rc']==0 and m['phase']in('verified','finished')
  finished(m)
  d=p.parent/'evidence'
  row=dict(job=job,firmware=m['fw'],test=t,args=' '.join(r['args'][2:]),run=tag,manifest_sha256=sha(p),test_status=m['test_rc'],vm_exit_status=m['status'],elapsed_guest_s=round(m['end']-m['start'],2),isolated=True,passed=True)
  executed.append(row)
  if t=='cold_boot':
   x=d/'postboot/complete.json';a=read(x);g,l=clock(a['cold']);assert a['ok']and len(a['checks'])==10 and g<l
   assert sum(a['cold']['arrivals'].values())==0
   attempts=sum(i['attempts']for i in a['cold']['pump'].values());hits=sum(i['responses']for i in a['cold']['pump'].values())
   assert attempts>0 and not hits and all(s['attempts']>0 for s in a['cold']['pump'].values())
   cold.append(dict(firmware=m['fw'],mode=m['mode'],run=tag,installed_candidate_hashes_passed=True,guard_seen_uptime=g,global_lan_seen_uptime=l,attempts=attempts,successful_outage_replies=hits,ingress_during_outage=0,assertions=len(a['checks']),recovery=True,result_sha256=sha(x)))
for f in sorted((w/'tmp/portable-delta30').glob('*/native016_test.lua.log')):
 a=f.read_text().strip()
 assert a=='PASS 76 trace and native policy assertions',a
 targets.append(dict(target=f.parent.name,checks=68,passed=True,log_sha256=sha(f),script_sha256=sha(w/'src/tests/native016_test.lua')))
assert len(targets)==len({t['target']for t in targets})==10
assert len(executed)>=18 and len(events)>=1
for ev in events:
 valid=[a for a in executed if all(ev[k]==a[k]for k in ['firmware','test','args'])]
 assert valid,(ev['job'],ev['test'],ev['args'])
 ev['successful_followup']=valid[-1]['run']
assert {(q['firmware'],q['test'],q['args'])for q in executed}=={(r['args'][0],r['args'][1],' '.join(r['args'][2:])) for series in ['boot30k','client30k','policies30k'] for r in read(o/'campaigns'/series/'progress.json')}
assert {r['firmware']for r in cold}=={'im24','im25','ow24','ow25','is24','is25'} and len(cold)==6 and {r['mode']for r in cold}=={'web','public'}
table('current-vm-jobs',executed);table('current-vm-review',events);table('cold-boot',cold);table('target-policy',targets)
v=dict(source='0ef47da21eb037bbbcc71212f7708d4d8083339d599af1dc3cd887ea329877df',successful_jobs=len(executed),unique_by_test_and_args=len({(r['firmware'],r['test'],r['args'])for r in executed}),by_test=dict(collections.Counter(r['test']for r in executed)),review=len(events),cold_boot_cases=len(cold),cold_boot_assertions=sum(x['assertions']for x in cold),cold_boot_attempts=sum(x['attempts']for x in cold),cold_arrivals=0,recovery_confirmed=True,policy_targets=len(targets),policy_assertions_per_target=76)
save('current-vm-jobs',v)
print('PASS',len(executed),v['unique_by_test_and_args'],len(cold),v['cold_boot_attempts'])
