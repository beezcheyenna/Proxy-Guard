if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,statistics
subtables=[]
for f in sorted(P("proof/cases").glob("*/*-updates.tsv")):
 rows=[x.split() for x in f.read_text().splitlines()]
 if not any(y[1]=='add' for y in rows):continue
 def getfile(key):return P(str(f).replace('updates.tsv',key))
 info=json.loads(getfile("measure.json").read_text());e=info['exit_ns']
 add=max(int(t[0]) for t in rows if t[1]=='add')
 ht=getfile('timeline.tsv').read_text().splitlines()
 main=ht[0].split()[2];procs=[x.split()for x in ht[2:]]
 close=[a for a in procs if a[2]==main and a[3]=='D' and a[8]=='3' and int(a[0])>=add-2000000 and int(a[0])<info['flush_ns']]
 if close:
  seg=[close[0]]
  for a in close[1:]:
   if float(a[0])-float(seg[-1][1])>2600000:break
   seg.append(a)
  close=seg
 workers=[a for a in procs if a[2]!=main]
 pre=[a for a in workers if int(a[1])<add]
 post=[a for a in workers if int(a[0])>=add]
 rel=lambda t:round((int(t)-e)/1e6,4)
 stm=lambda x: x[2]+"@"+str(rel(x[0]))
 close_ms=round((int(close[-1][1])-int(close[0][0]))/1e6,4) if close else ''
 val=dict(case=f.parent.name,trial=f.name[:-12],renew=rel(add),close_from=rel(close[0][0])if close else '',close_to=rel(close[-1][1]) if close else '',close_span=close_ms,close_count=len(close),wchan=','.join(sorted({x[9]for x in close})),last_worker=stm(pre[-1]) if pre else '',first_worker=stm(post[0]) if post else '',revoke=rel(info['flush_ns']))
 subtables.append(val)
 print(' '.join(str(v)for v in val.values()))
if subtables:
 with open('renewals.tsv','w')as fh:
  w=csv.DictWriter(fh,fieldnames=list(subtables[0]),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(subtables)
