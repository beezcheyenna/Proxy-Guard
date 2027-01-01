[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
for n in $(seq 1 130);do if grep -qx 'aligned2 0' logs/extra.log;then break;fi
 if grep -q '^aligned2 1' logs/extra.log;then tail -n3 logs/extra.log;exit 3;fi
 sleep 5
done
grep -qx 'aligned2 0' logs/extra.log
date -u
python3 -B verify-final.py --final |tee logs/final-qa.log
python3 -B verify-cases.py --final |tee logs/final-cases.log
python3 -B check-follow.py --final >logs/final-follow.log
tail -n1 logs/final-follow.log
python3 -B summarize.py |tee logs/final-summary.log|tail -n2
python3 -B latency.py --final |tee logs/final-latency.log
python3 -B thread-check.py --final |tee logs/final-threads.log
python3 -B verifyui.py >logs/final-ui.log;python3 -B collect-ui.py
python3 -B - <<'PY'
import csv,json
from pathlib import Path as P
def table(p):
 with P('report',p).open()as f:return list(csv.DictReader(f,delimiter='\t'))
assert [(x['run'],x['phase']) for x in table('results.tsv') if x['enforcement']=='blocked' and not x['phase'].endswith('stop') and x['phase']!='sink-drop']==[('9ebf9c1e','on-restart'),('9ebf9c1e','switch-off')]
st=json.loads(P('report/verification.json').read_text())
assert st['stages']==dict(off=21,on=19,stopped=4,single_drop=2,recovery_failure=2)
assert len(table('inflight.tsv'))==14 and all(r['sent']=='4' and r['received']=='0'for r in table('inflight.tsv'))
assert len(table('ui.tsv'))==126 and len(table('screens.tsv'))==380
assert len(table('restart-followup.tsv'))==76
assert 'PASS 38 pairs' in P('logs/relations.log').read_text()
assert len(table('exit-timings.tsv'))==222
print('PASS evidence consistency, first-round failures recorded')
PY
echo 'REPACKAGE'
bash build.sh ipk >logs/repro.log 2>&1 || { tail -n10 logs/repro.log;exit 1; }
python3 -B scripts/ipk.py >logs/final-ipk.log
cmp ipk/*.ipk out/24-x86_64/*.ipk
cmp ipk/*.ipk candidate/*.ipk
(cd ipk && sha256sum -c SHA256SUMS)
cmp logs/source.sha256 logs/server.sha256
tail -n3 logs/repro.log; tail -n1 logs/final-ipk.log
python3 -B archive.py
(cd report;find . -type f ! -path './SHA256SUMS' -print0 |LC_ALL=C sort -z|xargs -0 sha256sum >../logs/report.sha256;cp ../logs/report.sha256 SHA256SUMS;sha256sum --quiet -c SHA256SUMS;wc -l SHA256SUMS)
date -u
echo 'CHECKS AND PACKAGING COMPLETE'
