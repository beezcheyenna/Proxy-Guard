"""Read-only reconciliation of staged and continuous outcomes. No guest control."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import collections as C, csv, json, re, sys
from pathlib import Path as P
from review import rows, read, Q, shaf
A=json.loads(read(P('net/analysis.json')))
T=json.loads(read(P('net/timing.json')))
M=json.loads(read(P('checks/r10.json')))
expected={'net-A2':16,'net-B2':15,'net-C':22,'net-D':22,'net-E':25,'net-F':14,'net-G':12,'net-D2':22,'net-H':27,'net-C2':22}
caseargs={'net-'+r.split()[0]:r.split()[1:] for r in read(P('net/commands')).splitlines()if r.strip()}
caseargs['net-D2']=caseargs['net-D']
caseargs['net-C2']=caseargs['net-C']
raw={}
for n in expected:
 if n not in A or A[n]['status']!='executed':continue
 a=A[n]; t=T[n]; p=Q/a['path']; j=json.loads(read(p/'case.json')); wd=p/a['platform']; d=wd/'evidence'; paired='peer' in j; sink=p/'peer'/'evidence' if paired else d
 checks=rows(d,'checks')+(rows(sink,'checks') if paired else [])
 markers=rows(sink,'milestones'); req=rows(sink,'https-begin'); seq=rows(sink,'sent'); arrivals=rows(sink,'arrivals'); samples=rows(sink,'samples')
 rc=raw[n]={}; test=rc['checks']={}
 test['clean_environment']=all(a['verifications'].values())
 test['expected_case']=[j['fw'],j['client'],j['scenario'],*j['args']]==caseargs[n]
 test['assertion_set']=len(checks)==len({c['key']for c in checks})==expected[n]
 test['assertion_values']=all(c['result']=='ok' and c['seen']==c['want']for c in checks)
 test['release']=all(z['release']==10 for z in t['appointments']) and len(t['appointments'])>0
 test['observation_errors']=not a.get('observer_errors')
 test['manifest']=M['sha']==shaf(P('candidate/SHA256SUMS').read_bytes())
 test['fresh_ui_install']=len(j['installed_ui'])==4 and all(h+'  '+f in read(wd/'resources.txt').splitlines() for f,h in j['installed_ui'].items())
 test['no_overlays']=not (Q/'staging'/p.name.rsplit('-',1)[-1]).exists()
 test['no_writable_base']=all(P(x).is_file() and not P(x).stat().st_mode&0o222 for paths in a['images'].values() for x in paths)
 test['sample_baseline']=len(samples)>=10 and (n not in ['net-C','net-C2','net-D','net-D2','net-H','net-E','net-G'] or len(seq)>0)
 test['flow_order']=all([x['version']+x['proto'] for x in g['probes']]==['4tcp','4udp','6tcp','6udp'] for g in samples+seq)
 marks=C.defaultdict(list)
 for y in arrivals:marks[y['tag']].append(y)
 probes=[x for g in samples+seq for x in g['probes']]
 test['unique_tags']=len(probes)==len({x['tag'] for x in probes})
 rc['unmatched']=[x['tag'] for x in probes if x['echo']!=bool(marks[x['tag']]) or any(y['protocol']!=x['proto'] for y in marks[x['tag']])]
 test['matching_probes']=not rc['unmatched']
 rc['total_probes']=len(probes);rc['echoed_probes']=sum(x['echo'] for x in probes)
 rc['trace']=[dict(group=g['n'],time=round(g['start'],3),echoes=[x['version']+x['proto'] for x in g['probes'] if x['echo']],retrans=[x.get('retrans') for x in g['probes'] if x['proto']=='tcp']) for g in seq if 0<sum(x['echo']for x in g['probes'])<4]
 # Confirm that the receipt path is consistent with the healthy sample for each client.
 oracle='healthy0' if paired else 'pre1'
 steady=next(g for g in samples if g['key']==oracle)
 src={x['version']+x['proto']:{y['source']for y in marks[x['tag']]} for x in steady['probes']}
 rc['baseline']={k:sorted(v)for k,v in src.items()}
 rc['unexpected_sources']=[x['tag'] for g in seq for x in g['probes'] if {y['source']for y in marks[x['tag']]} - src[x['version']+x['proto']]]
 test['matching_paths']=not rc['unexpected_sources']
 rc['blocked_samples']=[x['key']for x in samples if x['paths']==['silent']*4]
 rc['timed_state_counts']=dict(C.Counter(x['label']+'/'+x['verdict']for x in rows(d,'transitions')))
 rc['unexpected_timing']=[]
 if n in ('net-D2','net-C2'):
  original=n[:-1]
  orig=json.loads(read(P(A[original]['path'])/'case.json'))
  test['same_input']=all(j[x]==orig[x]for x in ('profile','kit','runner','source_media','installed_ui','fw','client','scenario','args'))
  test['distinct_guest']=j[j['fw']]['pid']!=orig[orig['fw']]['pid'] and j['started']>orig['finished'] and p.name!=A[original]['path'].split('/')[-1]
 if n=='net-B2':
  plan=next(x for x in markers if x['step']=='scheduled:plan')
  rc['schedule']=plan
  rc['schedule_uci']=[s for s in read(d/'last-guard.uci').splitlines()if 'schedule' in s]
 if n in ('net-C','net-C2'):
  for label in ['single-window','both','after-both']:
   view=[z for z in rows(d,'transitions') if z['label']==label]
   if view:
    rc[label]={'elapsed':round(view[-1]['elapsed'],2),'permit':[view[0]['permit'],view[-1]['permit']],'causes':dict(C.Counter('/'.join(z['causes'] or []) for z in view if z['verdict']=='blocked'))}
  rc['primary_outage']=[(x['host'],round(x['t'],3),x['delay'])for x in req if x['flag']=='ip-primary-timeout']
 if paired:
  resp=[x for x in markers if x['step']=='fixture:response']
  t0=next(x['t'] for x in resp if x['flag']=='')
  arrived=sorted(y['t']for x in seq for a0 in x['probes'] for y in marks[a0['tag']])
  rc['peer_first_arrival_after_restore']=round(min(arrived)-t0,2) if arrived else None
  test['pre_restore_no_arrivals']=bool(arrived) and min(arrived)>=t0
 if n=='net-F':
  rc['service']=[(x['step'],x.get('state'))for x in markers if x['step'].startswith('service-')]
print(json.dumps({n:dict(fail=[k for k,v in rc['checks'].items()if not v],probes=rc['total_probes'],partial=len(rc['trace'])) for n,rc in raw.items()},indent=1))
P('net/coverage.json').write_text(json.dumps(raw,ensure_ascii=False,indent=1)+'\n')
if '--final' in sys.argv:
 assert set(raw)==set(expected), set(expected)-set(raw)
 assert all(all(item['checks'].values()) for item in raw.values()),'Review flagged evidence'
