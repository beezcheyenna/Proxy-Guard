[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
export R=$W W=$W/h04
cd "$W"
export v=$W/vm out=$W/artifacts B=$W/artifacts/full-retest-102
python3 -B bin/audit.py > "$W/logs/current-summary.log"
python3 -B bin/measures.py
python3 -B - <<'PY'
from pathlib import Path as P
import os,json,time,sys
p=P(os.environ['R'])/'artifacts';jobs=json.load(open(p/'progress.json'))['jobs'];z=json.load(open('artifacts/audit.json'))
pool=[q for q in jobs if q.get('script')=='recheck.py' and q['state'] in ('running','queued')]
out=[]
for cell,v in z['grid'].items():
 if not v or any(r['ok']for r in v):continue
 f,c,m=cell.split('.');args=[f,'case','client_guard',c,m]
 if any(u['args']==args for u in pool):continue
 if len(v)==1:out.append(dict(script='recheck.py',args=args))
 print(cell,len(v),v[-1]['reason'][:98])
if out and any(x['state'] in ('running','queued') for x in jobs):
 file=p/('extra-r3retry-'+str(time.time_ns())+'.json')
 t=file.with_suffix('.new');t.write_text(json.dumps(out,indent=1));t.replace(file)
for key in ('lifecycle','compatibility'):
 s=z['summary'][key];print(key,s['passed'],s['first'],s['finished'])
print('checks',len(z['other']),[x['id'] for x in z['other']if not x['ok']])
PY
