if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,collections,json,hashlib
from pathlib import Path as P
def read(f):
 return list(csv.DictReader(open(f+'.tsv'),delimiter='\t'))
data=read('evidence/report/runs')
keyed={q['id']:q for q in data if q['outcome']!='fixture-error'}
trace=read('checks/restart')
assert len(trace)==4 and {'extra-restart','test-restart','recheck-restart-r9','reference-restart-r8'}==set(q['id']for q in trace)
exceptions=[v for v in read('evidence/report/checks') if v['good']!='1']
assert any(v['id']=='extra-restart'and v['label']=='reloaded.flow0' for v in exceptions)
print('Unmodified exit status and flow outcome by cohort')
for name,condition in [('r8',lambda k:k.startswith('reference-')),('r9',lambda k:not k.startswith('reference-'))]:
 cases={k for k in keyed if condition(k)}
 fail=[q for q in exceptions if q['id']in cases]
 allrows=[q for q in read('evidence/report/checks')if q['id']in cases]
 print(name,len(cases),'cases',collections.Counter(keyed[k]['outcome']for k in cases),len(allrows),'checks',len(fail),'failed')
for e in exceptions: print('FAIL',e['id'],e['label'],e['seen'],e['expected'])
for z in trace:
 print(z['id'],z['outcome'],z['failed'],z['send1_s'],z['echo1'],z['send2_s'],z['echo2'])
assert all(z['outcome']!='review' or z['id']in {e['id']for e in exceptions} for z in data)
assert all(q['good']=='1' for q in read('evidence/report/checks') if not q['label'].startswith('reloaded.flow'))
z=keyed['recheck-patient-peer']
d=P('evidence/vm/runs')/z['run']/'ow24/evidence'
def rows(key):return [json.loads(r)for r in (d/(key+'.jsonl')).read_text().splitlines() if r.endswith('}')]
end=next(y['t']for y in rows('milestones')if y['step']=='phase:back')
tags={k['tag']:k['t']for k in rows('arrivals')}
msgs=[p for p in rows('established')if p['stage']=='cut'and p['proto']=='tcp']
assert len(msgs)==8 and all(tags[m['tag']]>end for m in msgs)
assert all(y['back_success']==86 for y in rows('resumption'))
print('TCP arrivals only after restored and externally revalidated',min(round(tags[m['tag']]-end,2)for m in msgs),max(round(tags[m['tag']]-end,2)for m in msgs))
with open('checks/recovered-tcp.tsv','w') as h:
 w=csv.writer(h,delimiter='\t',lineterminator='\n');w.writerow(['version','tag','send_t','arrival_t','confirmed_recovery_t','arrival_after_confirmation_s'])
 for y in msgs:w.writerow([y['v'],y['tag'],y['start'],tags[y['tag']],end,round(tags[y['tag']]-end,3)])
