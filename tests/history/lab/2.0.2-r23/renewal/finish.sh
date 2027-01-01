[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
python3 -B audit.py --final | tee logs/isolation.log
python3 -B - <<'PY' | tee logs/queue-review.log
from pathlib import Path as P
import json
rows=[s.split()for s in P('logs/queue.log').read_text().splitlines()if ' end 'in s]
assert len(rows)==36 and len({x[2]for x in rows})==36
assert [s[2]for s in rows if s[3]!='0']==['is24-fresh']
failed=next(P('preflight/unlaunched').glob('*/case.json'))
c=json.loads(failed.read_text())
assert c['fw']=='is24' and c['scenario']=='fresh' and c['result']=='incomplete' and not c.get(c['fw'],{}).get('boot')
assert "scratch/gencheck" in (failed.parent/'runner-error.txt').read_text()
ok=next(P('vm/runs').glob('*is24-none-fresh*/case.json'))
d=json.loads(ok.read_text())
assert d['verified'] and d['result']=='executed' and d['is24']['exit']==0 and ok.parent.name+' executed' in P('logs/is24-fresh-retry.log').read_text()
print('35 of 36 initial jobs passed. iStoreOS fresh installation did not boot on the first attempt because the test helper gencheck was missing.')
print('Rebuilt gencheck from the same sources with scratch/probe-build. Retried',ok.parent.name,'and all',len(d['tests']),'checks passed.')
print('PASS all 36 required jobs after retry. See isolation.tsv for completed guests including additional suites.')
PY
if test -d ipk;then
 cmp ipk/*.ipk candidate/*.ipk
 test ! -e preflight/ipk-first-review
 mv ipk preflight/ipk-first-review
fi
bash build.sh ipk >logs/repro.log 2>&1 || { tail -n9 logs/repro.log;exit 1; }
cmp ipk/*.ipk candidate/*.ipk
cmp ipk/*.ipk preflight/ipk-first-review/*.ipk
cmp ipk/*.ipk out/24-x86_64/*.ipk
cmp verify-ipk/*.ipk ipk/*.ipk
cmp logs/libs.initial logs/libs.final
cmp logs/server.sha256 logs/source.sha256
python3 -B scripts/ipk.py >logs/final-ipk.log;tail -n1 logs/final-ipk.log
(cd ipk; sha256sum -c SHA256SUMS)
cat ipk/SHA256SUMS
printf '%s\n' 'PASS identical after supplemental iStoreOS Nikki restart' >> logs/repro.log
python3 -B package-audit.py >logs/package-audit.log
python3 -B export-diag.py >logs/export-diag.log
bash collect.sh >logs/collect-final.log
cp -a ack-test.sh audit.py finish.sh export-diag.py regression_jobs.py package-audit.py run-native report/scripts/
cp -a preflight/unlaunched report/checks/
cp -a scratch/probe-build report/scripts/clients/
date -u;du -sh report proof
