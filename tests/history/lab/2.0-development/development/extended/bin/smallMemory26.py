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



rows=[];covered={};failed=[];verified_pinned={};pinned_fail=[]
for f in sorted((o/'x86-reduced').glob('*/manifest.json')):
 m=read(f)
 if os.getenv("INTERIM") and not m.get("stopped"):continue
 c=m['command'];d=f.parent;ev=d/'evidence';report=ev/'native-client-pair-result.json'
 assert m['id']==d.name and m['test']=='client_pair'and m['kvm']['enabled']and m['stopped']and m['powered_off']and m['status']==0 and m['integrity_rc']==0
 assert c[c.index('-smp')+1]=='1'and c[c.index('-m')+1]=='256'and c[c.index('-nic')+1]=='none'
 assert not any(m.get(k)for k in ('capture_error','export_error','end_error'))
 v=read(report)
 assert v['ok']==m['ok']and bool(m['test_rc'])!=v['ok']and v['case']==m['combo']and v['reset']['status']=='verified'and v['mode_order']==['public','web']
 for mode in ('public','web'):
  e=ev/'client-pair'/mode
  x=v['modes'][mode];ok=x['ok'];hist=e/'pg-native-status-history.jsonl'
  a=[json.loads(l)for l in hist.read_bytes().splitlines()if l]
  gaps=[n['observed_monotonic']-p['observed_monotonic'] for p,n in zip(a,a[1:])]
  assert x['test_processes_drained']and not x['timed_out']
  reason=""
  k=(m['fw'],m['combo'],mode)
  if ok:
   j=read(e/'integration.json')
   assert j['ok']and j['case']==m['combo']and len(j['checks'])==x['checks']>=30 and x['coverage_scope']=='full'
  else:
   failed.append((k,m['end']))
   if m.get('trial_host_mask'):pinned_fail.append((k,m['end']))
   issue=[t for t in (e/'guest.log').read_text().splitlines() if t.startswith('AssertionError: ')]
   assert len(issue)==1
   reason=issue[0][16:].split(':',1)[0]
   assert reason in ('native client restart completes stable observation','60 seconds of stable monitoring returns to normal mode'),(reason,max(gaps),d.name)
   assert not v['ok'] and m['test_rc']!=0 and not m['ok']
   print('failed as observed',d.name,mode,reason,'max sample interval',round(max(gaps),3))
  if ok and v['ok']:covered[k]=max(covered.get(k,0),m['start'])
  if ok and v['ok']and m.get('trial_host_mask'):verified_pinned[k]=max(verified_pinned.get(k,0),m['start'])
  rows.append(dict(firmware=m['fw'],guest_vcpu=1,guest_mib=256,combo=m['combo'],mode=mode,passed=ok,pair_complete=v['ok'],failed_assertion=reason,checks=x['checks'],reserved_host_cpus=bool(m.get('trial_host_mask')),max_observation_gap_s=round(max(gaps),4),run=m['id'],manifest_sha256=sha(f),report_sha256=sha(report),status_sha256=sha(hist)))
print('low-memory attempts',len(rows)//2,'mode failures',len(failed),'later full pairs still required',[(k,at)for k,at in failed if covered.get(k,0)<=at])
if os.getenv("INTERIM"):sys.exit(0)
for pin in [True,False]:
 assert set((r['firmware'],r['combo'])for r in rows if r['reserved_host_cpus']==pin)==set(itertools.product(['ow24','ow25'],['p2s','pws']))
assert set(covered)==set(itertools.product(['ow24','ow25'],['p2s','pws'],['public','web']))
assert all(covered[k]>at for k,at in failed)
assert set(verified_pinned)==set(covered)
assert all(verified_pinned[k]>at for k,at in pinned_fail)
table('small-memory-client-tests',rows)
save('small-memory-summary',dict(configured_mib=256,vcpus=1,unique_modes=len(covered),attempted_modes=len(rows),failed_attempts=len(failed),covered_by_fresh_run=len(failed),maximum_gap_s=max(r['max_observation_gap_s']for r in rows),meaning='The 256 MiB tests use a single virtual CPU. The repeat changes host scheduling only. This is a tested configuration and does not establish the minimum amount of memory for other clients.'))
print(len(covered),'verified low-memory modes',len(rows),'attempts')
