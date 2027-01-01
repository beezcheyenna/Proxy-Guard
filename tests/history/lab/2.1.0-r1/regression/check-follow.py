if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter
import csv,json,sys
def read(f):return json.loads(f.read_text())
def rows(e,name):return [json.loads(x) for x in (e/(name+'.jsonl')).read_text().splitlines()]
def save(name,info):
 if info:
  with (P('report')/name).open('w')as f:
   w=csv.DictWriter(f,fieldnames=info[0],delimiter='\t',lineterminator='\n')
   w.writeheader();w.writerows(info)
counts=Counter();report=[];fail=[];coverage=Counter()
for section,n in [('extra27',4),('stress27',10),('strict27',1),('policy27',1)]:
 for run in sorted(P(section,'runs').glob('*/case.json')):
  c=read(run)
  if c['result']!='executed':continue
  coverage[section]+=1
  assert ((c['client']=='pwxr' and c['fw']=='is24') or (section=='policy27' and c['client']=='pwsr' and c['fw']=='ow24')) and c['verified'] and c['ipk']==P('candidate/SHA256SUMS').read_text().split()[0]
  e=run.parent/c['fw']/'evidence';k=run.parent.name[-8:]
  r=rows(e,'result'); sent={z['key']:z for z in rows(e,'samples')};received={z['tag'] for z in rows(e,'arrivals')}
  trace=rows(e,'watch');debug=rows(e,'progress') if section!='strict27' or (e/'progress.jsonl').is_file() else []
  if section=='policy27':assert {x['key']:x['value'] for x in rows(e,'tuning')}==dict(passwall_watch='1',passwall_log_watch=str(int(c['fw']=='ow24')),fast_wait_seconds='15',fast_stable_seconds='60',public_hb_recover='2')
  assert all(z['rc']==0 for z in rows(e,'commands'))
  assert not (e/'sensor-errors.jsonl').exists()
  def test(name,blocked):
   sample=sent[name];assert len(sample['probes'])==4 and sample['paths']==(['silent' if blocked else 'proxy']*4),(name,sample['paths'])
   for a in sample['probes']:assert (a['tag'] in received)==a['echo']==(not blocked),(name,a)
  test('before',False);test('during-restart',True)
  counts['during_probes']+=4
  assert any(t['kind']=='drop' and t['label']=='on-restart'for t in rows(e,'signals'))
  assert rows(e,'inflight')[0]['paths']==['silent']*4
  assert r[0]['key']=='pre-enabled' and r[-1]['key']=='switch-off'
  reboots=0
  for row in r:
   key=row['key'];stop=key.endswith('-stop');restart=key=='on-restart' or (key.startswith('restart-') and key[8:].isdigit())
   st=row['state'];dec=row['decision'];deny=st['enforcement']=='blocked'
   assert (row['setting']=='1')==(key!='switch-off')
   assert not st['stale'] and st['mode']=='guard' and st['enabled']
   test('pg-'+key,deny)
   logs=[a for a in trace if a['label']==key];diag=[a for a in debug if a['label']==key]
   first=next((a['dt']for a in logs if a['state'].get('enforcement')=='allowing' and not a['state'].get('stale')),None)
   if not stop and deny: fail.append((k,key))
   if stop:
    assert deny and row['socks']!='echo' and row['paths']==['silent']*4
    counts['stopped']+=1
   elif not deny:
    assert st['enforcement']=='allowing' and not st['block_reasons'] and row['paths']==['proxy']*4 and row['socks']=='echo'
    assert not dec['error'] and not dec['closed'] and dec['family']=='dual' and dec['updated']!=None
    assert bool(row['sink'])==(key!='switch-off')
    counts['forwarding']+=1
    if restart:reboots+=1;counts['restarts']+=1
    if key.endswith('-start'):counts['starts']+=1
   report.append(dict(id=k,lab=section,fw=c['fw'],core=c['client'],phase=key,enforcement=st['enforcement'],reason=','.join(st['block_reasons']),seconds=round(logs[-1]['dt'],3),first_allow=round(first,3)if first!=None else None,ready=diag[-1]['ready'] if diag else None,result=bool(dec.get('updated')),socks=row['socks']=='echo',paths=','.join(row['paths'])))
  print(k,section,len(r),'stages',reboots,'of',n,'restarts',len(debug),'snapshots')
  if reboots!=n:fail.append((k,reboots,n))
save('restart-followup.tsv',report)
print('tests',dict(coverage),dict(counts),'problems',fail)
if '--final' in sys.argv:
 assert coverage==Counter({'extra27':2,'stress27':2,'strict27':2,'policy27':2})
 assert counts['restarts']==32
assert not fail
