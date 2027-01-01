if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,json,collections,math,statistics,hashlib,sys
from pathlib import Path as P
r=P('report')
rows=list(csv.DictReader((r/'exit-timings.tsv').open(),delimiter='\t'))
detail=[]
def ms(n):return round(n/1e6,5)
def filehash(p):return hashlib.sha256(p.read_bytes()).hexdigest()
for q in rows:
 p=P(q['file']);trial=q['trial']
 t=p.with_name(trial+'-timeline.tsv')
 if not t.is_file():
  assert q['group'] not in ('synced','traced','blocktime')
  continue
 doc=json.loads(p.read_text())
 h=t.read_text().splitlines()
 head=h[0].split()
 main=int(head[2]);target=int(head[4]);seen=int(head[6]);e=min(doc['exit_ns'],seen)
 assert target==doc['pid'] and e>0
 events=list(csv.DictReader(h[1:],delimiter=' '))
 for a in events:
  for k in ('start','end','tid','wait','call'):a[k]=int(a[k])
 worker=[e for e in events if e['tid']!=main]
 before=[a for a in worker if a['end']<=e]
 after=[a for a in worker if a['start']>=e]
 left=before[-1]['tid'] if before else None
 right=after[0]['tid'] if after else None
 same=left and left==right
 wait=[a for a in worker if e<=a['start']<=doc['flush_ns'] and a['state']=='D' and a['wchan']=='nf_tables_trans_destroy_flush_work']
 tx=[a for a in worker if e<=a['start']<=doc['flush_ns'] and a['state']=='D' and a['call']==44]
 # The interval is the first and last matching sample. It does not count unsampled execution time.
 sequence=0;prev=None
 for a in wait:
  if prev!=None and a['start']-prev>3300000:sequence+=1
  prev=a['end']
 renew=doc.get('renew_ns')
 if q['group']=='synced':
  assert 0<doc['replace_ns']<=renew<=doc['kill_ns']
  assert any(x['trial']==trial and x['returncode']==0 for x in map(json.loads,(p.parent/'tracer.jsonl').read_text().splitlines()))
 same_renew=q['thread_before'] and q['thread_before']==q['thread_after']
 detail.append(dict(id=q['id'],fw=q['fw'],version=q['version'],group=q['group'],trial=trial,stop_ms=q['stop_ms'],earliest_exit_ns=e,tid_before_exit=left,tid_after_exit=right,continuous_exit=bool(same),renew_to_kill_ms=ms(doc['kill_ns']-renew)if renew else None,continuous_renewal=bool(same_renew) if renew else None,blocked_send=len(tx),first_send=ms(tx[0]['start']-e) if tx else '',last_send=ms(tx[-1]['end']-e) if tx else '',samples_waiting=len(wait),first_kernel_wait=ms(wait[0]['start']-e) if wait else '',last_kernel_wait=ms(wait[-1]['end']-e) if wait else '',gaps=sequence,trace_sha256=filehash(t)))
with (r/'thread-samples.tsv').open('w')as f:
 writer=csv.DictWriter(f,fieldnames=detail[0],delimiter='\t',lineterminator='\n');writer.writeheader();writer.writerows(detail)
for version in ('2.1.0-r1','2.1.0-r3'):
 sub=[q for q in detail if q['version']==version and q['group']=='synced']
 print(version,'samples',len(sub),'same thread at exit',sum(row['continuous_exit']for row in sub),'at renewal',sum(row['continuous_renewal']for row in sub))
 if '--final'in sys.argv:assert len(sub)==48
for q in rows:
 if float(q['stop_ms'])<40:continue
 t=next((z for z in detail if z['id']==q['id'] and z['trial']==q['trial']),None)
 print(q['id'],q['trial'],q['stop_ms'],(t['continuous_exit'],t['samples_waiting'],t['first_kernel_wait'],t['last_kernel_wait'])if t else 'untraced')
