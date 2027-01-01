if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,statistics,collections,math
root=P(__file__).resolve().parent
table=list(csv.DictReader((root/'timings.tsv').open(),delimiter='\t'))
cases=[]
for r in table:
 f=root.parent/r['file']; data=json.loads(f.read_text()); tr=f.with_name(f.name.replace('measure.json','timeline.tsv'))
 e=data['exit_ns'];early=e
 if tr.exists():
  other=int(tr.read_text().splitlines()[0].split()[6])
  assert other>data['last_live_ns']
  early=min(e,other)
 ms=lambda t:round(t/1e6,6)
 lasttx=max(q['last_tx'] for q in data['paths'].values())
 first=max(q['first_missing_tx'] for q in data['paths'].values())
 target=(r['fw']=='is24')==(r['role']=='manager')
 g=r['group'];jobs=int(r['jobs'])
 mode='prior' if g.startswith('prior') else ('busy' if jobs else 'normal')
 cases.append(dict(mode=mode,group=g,case=r['case'],trial=f.name[:-13],role=r['role'],client='PassWall' if r['fw']=='is24' else 'PassWall2',jobs=jobs,target=target,seen_ms=ms(first-e),stop_ms=ms(first-early),last_sent_pass_ms=ms(lasttx-early),upper_ms=ms(first-data['last_live_ns']),interval_ms=ms(early-data['last_live_ns']),gap_ms=ms(first-lasttx),kill_to_stop=ms(first-data['kill_ns']),revoke_seen=ms(data['flush_ns']-early),observers_ms=ms(e-early),file=r['file']))
def save(name,rs):
 with (root/name).open('w')as out:
  w=csv.DictWriter(out,fieldnames=rs[0],delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(rs)
save('windows.tsv',cases)
def agg(grp,scope,mask):
 if not mask:return
 med=statistics.median
 a=lambda key:[v[key] for v in mask]
 stats.append(dict(group=grp,scope=scope,n=len(mask),median=round(med(a('seen_ms')),5),max_seen=max(a('seen_ms')),median_earlier=round(med(a('stop_ms')),5),max_earlier=max(a('stop_ms')),signals_max=max(a('kill_to_stop')),max_last_pass=max(a('last_sent_pass_ms')),max_est_window=max(a('upper_ms')),read_max=max(a('interval_ms')),n40=sum(t>=40 for t in a('stop_ms')),uncertain40=sum(t>=40 for t in a('upper_ms'))))
stats=[]
for grp in ('all_new','normal','busy','client','series','renew','load','no_trace'):
 for sc in ('all','both_targets','PassWall','PassWall2','sscore','p2manager'):
  mask=[v for v in cases if v['mode']!='prior' and (grp=='all_new' or grp==v['group'] or grp==v['mode'] or (grp=='no_trace' and not (root.parent/v['file']).with_name(v['trial']+'-timeline.tsv').exists())) and (sc=='all' or (sc=='both_targets' and v['target']) or (sc==v['client'] and v['target'])or (sc=='sscore' and v['client']=='PassWall' and v['role']=='core') or (sc=='p2manager' and v['client']=='PassWall2' and v['role']=='manager'))]
  agg(grp,sc,mask)
save('summary.tsv',stats)
print((root/'summary.tsv').read_text().splitlines()[0])
for ln in (root/'summary.tsv').read_text().splitlines()[1:]:
 if ln.split()[1] in ('all','PassWall','PassWall2') and ln.split()[0] in ('all_new','normal','busy'):print(ln)
print('Slow and uncertain')
for v in sorted([v for v in cases if v['mode']!='prior'],key=lambda v:-v['upper_ms'])[:8]:
 print(v['group'],v['client'],v['trial'],'jobs',v['jobs'],*(str(v[k]) for k in ('last_sent_pass_ms','seen_ms','stop_ms','upper_ms','kill_to_stop')))
