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



from datetime import datetime,timezone
expect=set(itertools.product('is24 is25 ow24 ow25 im24 im25'.split(),'live five healthy heartbeat service'.split()))
allrows=[]
for f in sorted(o.glob('runs/*-race-*/manifest.json')):
 m=read(f)
 if not m.get('stopped') and os.getenv('INTERIM'):continue
 d=f.parent;fw=m['fw'];variant=m['variant'];folder=d/'evidence/steady'
 assert (fw,variant)in expect and d.name==m['id']and m['id'].startswith(fw+'-race-'+variant+'-steady_state-pwx-')
 assert m['test']=='steady_state'and m['server']=='sing-box'and m['mode']=='public'
 finished=m.get('powered_off')is True
 assert m['stopped']and m['status']==0 and m['kvm']['enabled']
 assert m['command'][m['command'].index('-nic')+1]=='none'
 assert not any(m.get(k)for k in ('capture_error','export_error','end_error'))
 assert m['integrity_rc']==0 and m['tester_sha256']==sha(w/'opt/proto/gapRace18.py')
 a=read(folder/'complete.json')
 assert a['original_configuration_restored']and m['ok']==a['ok']==(m['test_rc']==0)and a['variant']==variant
 assert 'installed final package payload hashes match'in a['checks'][0]and'four protected flows pass before'in a['checks'][1]
 samples=read(folder/'samples.json');total=len(samples)
 assert total>=2
 gaps=[(round(y['up']-x['up'],3),x['time'],y['time'])for x,y in zip(samples,samples[1:])]
 gap,begin,end=max(gaps)
 trial=bool(a.get('diagnosis'))
 if not finished:
  assert m['ok'] and trial and m['test_rc']==0 and m['status']==0
 outcome='incomplete shutdown confirmation' if not finished else 'passed' if m['ok'] else ('test assertion failed'if trial else 'precondition not reached')
 assert trial or (not m['ok'] and {z['label']for z in samples}=={'opportunity'}and 'assert time.monotonic()<stop'in a['error'])
 notices=collections.Counter(t['fast'].get('notice')for t in samples)
 assert sum(t['label']=='release'for t in samples)==int(trial)
 failure=''if a['ok']else next((line.strip()for line in a.get('error','').splitlines()if line.strip().startswith('assert ')),'')
 allrows.append(dict(firmware=fw,variant=variant,run=d.name,started=m['start'],finished=m['end'],guest_assertions=m['ok'],shutdown_confirmed=finished,guest_pass=m['ok']and finished,phase_reached=trial,outcome=outcome,assertion=failure,samples=total,longest_sample_interval_s=gap,interval_start_utc=datetime.fromtimestamp(begin,timezone.utc).isoformat(),interval_end_utc=datetime.fromtimestamp(end,timezone.utc).isoformat(),samples_with_expired_permit_notice=notices['permit_expired'],restoration_confirmed=a['original_configuration_restored'],test_sha256=m['tester_sha256'],evidence_sha256=sha(folder/'samples.json'),result_sha256=sha(folder/'complete.json'),manifest_sha256=sha(f)))
allrows.sort(key=lambda r:r['started'])
confirmed=set();missing=[]
for r in allrows:
 k=r['firmware'],r['variant']
 if r['guest_pass']:
  assert k not in confirmed
  confirmed.add(k)
 else:
  candidates=[v for v in allrows if (v['firmware'],v['variant'])==k and v['started']>=r['finished']and v['guest_pass']and v['test_sha256']==r['test_sha256']]
  if not candidates:missing.append(r['run'])
 r['passed_after_failure']=''if r['guest_pass']else (candidates[0]['run'] if candidates else '')
assert confirmed<=expect
table('service-gap-attempts',allrows)
print('gap trials',len(allrows),'conditions confirmed',len(confirmed),'of',len(expect),'unresolved failures',missing)
if not os.getenv('INTERIM'):
 assert not missing and expect==confirmed
 original=read(dest/'service-gap-review.json')
 assert len(confirmed)==original['verified_conditions']==30
 assert len(allrows)==original['final_attempts']+sum(not r['phase_reached']or not r['shutdown_confirmed']for r in allrows)
 save('service-gap-complete',dict(attempts=len(allrows),combinations=len(confirmed),unconfirmed_shutdown=sum(not v['shutdown_confirmed']for v in allrows),precondition_failures=sum(not r['phase_reached']for r in allrows),failed_after_start=original['repeated'],all_failures_followed_by_full_pass=True,injection_note='After preconditions the trial includes an intentional delay. The table reports each largest interval for context.'))
