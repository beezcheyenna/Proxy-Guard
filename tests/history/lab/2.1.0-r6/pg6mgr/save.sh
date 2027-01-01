[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
for n in first second detail align unit;do test "$(cat logs/$n.rc)" = 0;done
python3 -B review.py --final |tee logs/review.log
( cd "$R/src";sha256sum --quiet -c "$R/logs/server.sha256" )
(cd "$R"/ipk;sha256sum -c SHA256SUMS)
mkdir -p evidence/{original,method,logs}
cp logs/{first,second,unit,review,align,detail,timer,build}.log evidence/logs/
cp vm/logs/vm.jsonl evidence/logs/
cp build-only.sh test-only.diff first.sh second.sh detail.sh align.sh unit.sh mark.py timer.sh diag.py review.py jobs.py watch-{detail,original}.c scratch/isolated-signal.py "$R"/comparison/meter2.c evidence/method/
for k in mtrace matched rtrace renewcheck actual detail;do mkdir -p evidence/method/$k;cp vm/$k/client/measure.py vm/$k/route.py evidence/method/$k/;done
cp "$R"/renew/runs/*aabe50d5/ow24/evidence/04-manager* evidence/original/
cp "$R"/comparison/runs/*553eafc4/is24/evidence/{01-manager*,obs-18410.tsv} evidence/original/
python3 - <<'PY'
from pathlib import Path as P
import hashlib,csv,json,os
r=P(os.environ['R'])
dst=P('evidence/original')
results=[]
for key,group,fw,t,tid in [('aabe50d5','renew','ow24','04-manager',14186),('553eafc4','comparison','is24','01-manager',18598)]:
 d=next((r/group/'runs').glob('*'+key))/fw/'evidence'
 src=d/(t+'-measure.json');m=json.loads(src.read_text());z=m['kill_ns']
 prev=next(x for x in csv.DictReader((r/'report'/'capture-all.tsv').open(),delimiter='\t')if x['id']==key and x['trial']==t)
 assert hashlib.sha256(src.read_bytes()).hexdigest()==prev['sha256']
 for n in ['pretrial','after','cpu','counters']:
  f=d/(n+'.jsonl')
  if not f.exists():continue
  lines=[s for s in f.read_text().splitlines() if json.loads(s)['trial']==t]
  if lines:(dst/(t+'-'+n+'.jsonl')).write_text('\n'.join(lines)+'\n')
 for ln in (dst/(t+'-timeline.tsv')).read_text().splitlines()[2:]:
  x=ln.split();a,b=[(int(e)-z)/1e6 for e in x[:2]]
  if int(x[2])==tid and -30<=b and a<100:
   results.append(dict(run=key,worker=tid,start=a,end=b,span=round(b-a,6),state=x[3],cpu_ms=int(x[5])/1e6,wait_ms=int(x[6])/1e6,call=x[8],wchan=x[9]))
with (dst/'workers.tsv').open('w') as f:
 w=csv.DictWriter(f,fieldnames=list(results[0]),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(results)
print('verified originals')
PY
(cd "$B"/raw;find . -type f -print0 | LC_ALL=C sort -z |xargs -0 sha256sum) >evidence/raw.sha256
(cd "$B"/raw;tar -cf - .|xz -T2 -2 >"$A/evidence/runs.tar.xz")
cp -p evidence/{raw.sha256,runs.tar.xz} .
(cd evidence;find . -type f ! -name SHA256SUMS -print0 |LC_ALL=C sort -z|xargs -0 sha256sum >SHA256SUMS;sha256sum -c --quiet SHA256SUMS;wc -l raw.sha256 SHA256SUMS)
tar cf "$B/deliver.tar" -C evidence .
sha256sum "$B/deliver.tar"
du -sh "$B/deliver.tar"
date -u
