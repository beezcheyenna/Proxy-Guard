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



def remaining(r):
 return [(((v['nftables'][-1]['set'].get('elem')or[{}])[0].get('elem')or{}).get('expires'))for v in r['rules']]
def sample_of(rows,name):
 r,=[s for s in rows if s['label']==name]
 return r
records=[];valid=set();observed=set()
for stage,base in [('before',w.parent/'final17'),('intermediate',w.parent/'guard17'),('final',w)]:
 folder=base/'artifacts/v14'
 for f in sorted((folder/'runs').glob('??2?-*steady_state*/*/steady/complete.json')):
  code=read(f)
  if 'diagnosis'not in code:continue
  d=f.parents[2];m=read(d/'manifest.json');diag=code['diagnosis'];fw=m['fw']
  if os.getenv('INTERIM')and not m.get('stopped'):continue
  assert m['id']==d.name and m['test']=='steady_state' and m['combo']=='pwx'and m['mode']=='public'and m['server']=='sing-box'
  assert m['powered_off'] and m['stopped'] and m['status']==0 and m['kvm']['enabled']
  assert m['command'][m['command'].index('-nic')+1]=='none'
  assert not any(m.get(k)for k in ('capture_error','export_error','end_error'))
  assert bool(m['ok'])==code['ok']==(m['test_rc']==0) and code['original_configuration_restored']
  assert 'installed final package payload hashes match'in code['checks'][0] and 'four protected flows pass before' in code['checks'][1]
  if stage=='final':assert m['tester_sha256']==sha(w/'opt/proto/gapRace18.py')
  else:assert m['tester_sha256'] in {sha(g)for g in (base/'opt/proto').glob('gap*.py')}
  package,=(folder/'gnu17-set').glob('*x86_64.'+('ipk'if fw.endswith('24')else'apk'))
  assert sha(package)==sha(base/'build'/('media-'+fw[-2:]+'-v14')/package.name)
  samples=read(f.parent/'samples.json')
  initial=sample_of(samples,'before');unlock=sample_of(samples,'release');post=sample_of(samples,'after')
  s=initial['fast'];hb=unlock['heartbeat'];phase=unlock['status']['phase']
  sample_time=unlock['up'];age=round(sample_time-s['updated_uptime'],3)
  assert age==diag['age']and age>4 and diag['same_listeners'] and diag['same_generation']
  assert diag['main']==phase and diag['last_ok']==hb['last_ok']==True and diag['before']=='normal'
  gates=remaining(unlock);after=remaining(post)
  live=all(t!=None and t>0 for t in gates)
  states=[t for t in samples if t['label']in('running','after')and t['fast']['updated_uptime']>s['updated_uptime']]
  assert states
  first=states[0]['fast'];wait=unlock['status'].get('probe_waiting')
  action=code.get('variant','forced tick' if 'dispatcher'in code else 'scheduler')
  stale=diag['overlay'].get('stale')is True
  path=any(t['status'].get('probe_waiting')=='path'for t in states)
  if stage!='final':
   reason=('earlier false delay with positive leases' if stale and live and phase=='healthy' and first['phase']=='delay' else 'baseline comparison')
  else:
   assert code['dispatcher']['rc']==0 and action in ('live','five','healthy','heartbeat','service')
   assert d.name.startswith(fw+'-race-'+action+'-')
   if code['ok']:
    assert stale and phase=='healthy' and wait in ('fast_missing','heartbeat','interval')
    assert (fw,action)not in valid;valid.add((fw,action));observed.add(wait)
    if action in ('live','five'):
     assert live and all(not r['fast']['holding'] and r['fast']['phase']=='normal' and r['fast']['trip']==s['trip'] for r in states)
     assert 'four protected flows pass after delayed publication' in code['checks'][-1] and all(k is not None and k>0 for k in after)
     reason='continuity verified by four protected flows'
    elif action=='service':
     assert gates[2]is None and first['holding'] and first['phase']=='sensitive' and first['probe_after']>sample_time
     assert all(r['fast']['phase']!='delay' for r in states)
     if not post['fast']['holding']:assert post['status']['last_success']>=first['probe_after']
     reason='service permit absent, held for fresh verification'
    else:
     assert gates[0 if action=='healthy'else 1]is None and first['phase']=='delay' and first['holding'] and after[2]is None
     reason='independent permission absent, recovery delay enforced'
   else:
    assert 'AssertionError:' in code['error']
    if not live and gates[2]in (0,None)and first['phase']=='sensitive' and first['holding']:
     reason='no positive service lifetime at release, required fresh verification'
    elif path and first['phase']=='delay' and first['holding'] and after[2]is None:
     reason='independent path revalidation at recovery, delayed'
    else:raise AssertionError((d.name,gates,phase,wait,first['phase'],code['error'][:154]))
  records.append(dict(stage=stage,firmware=fw,experiment=action,run=m['id'],guest_assertions=code['ok'],age_s=age,primary=phase,waiting=wait,mirrored_stale=stale,independent_healthy=hb['last_ok'],same_generation=diag['same_generation'],same_listeners=diag['same_listeners'],health_s=gates[0],heartbeat_s=gates[1],service_s=gates[2],first_phase=first['phase'],first_held=first['holding'],first_probe_after=first.get('probe_after'),final_phase=diag['after'],final_held=post['fast']['holding'],final_service_s=after[2],trip_increment=diag['advance'],path_recheck=path,interpretation=reason,restored=True,package_sha256=sha(package),guest_test_sha256=m['tester_sha256'],manifest_sha256=sha(d/'manifest.json'),data_sha256=sha(f.parent/'samples.json'),result_sha256=sha(f)))
print('Verified delayed observation cases',collections.Counter((r['stage'],r['guest_assertions'])for r in records),'combinations',len(valid))
if os.getenv('INTERIM'):sys.exit()
expect={(fw,variant)for fw in 'ow24 ow25 im24 im25 is24 is25'.split()for variant in ('live','service','heartbeat','healthy')}|{(fw,'five')for fw in ['ow24','ow25','is24']}
assert valid==expect and observed=={'fast_missing','heartbeat','interval'},(expect-valid,observed)
current=[r for r in records if r['stage']=='final']
bad=[r for r in current if not r['guest_assertions']]
for row in bad:
 later=[r for r in current if r['firmware']==row['firmware'] and r['experiment']==row['experiment'] and r['run']>row['run']and r['guest_assertions']]
 assert later
previous=[r for r in records if r['interpretation'].startswith('earlier false delay')]
assert {r['firmware'] for r in previous}=={'ow24','ow25','is24'}
assert all(any(r['firmware']==p['firmware']and r['experiment']=='five'and r['guest_assertions']for r in current)for p in previous)
table('service-gap-decisions',records)
save('service-gap-review',dict(final_attempts=len(current),verified_conditions=len(valid),repeated=len(bad),earlier_false_delay_reproductions=len(previous),waiting_variants=sorted(observed),continuity_tests=sum(r['guest_assertions']and r['experiment']in ('live','five')for r in current),independent_permit_withdrawals=sum(r['guest_assertions']and r['experiment'] in ('service','heartbeat','healthy') for r in current),restored_all=True))
