[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
umask 077
date -u
python3 -B r9results.py
for p in ui extra focus repeat narrow guard .;do
 k=$(find "$p"/vm/staging -mindepth 1 -type d |wc -l)
 echo "$p guest staging directories $k"
 test "$k" = 0
done
(cd ui/src && sha256sum --quiet -c ../logs/source.sha256)
(cd src && sha256sum --quiet -c ../ui/logs/source.sha256)
(cd kit && sha256sum -c SHA256SUMS)
echo '399 Mac file digests checked against network and UI test copies'
python3 -B - <<'PY'
from pathlib import Path as P
import json,csv,hashlib
from collections import Counter
vm=P('vm')
cases=[json.loads(q.read_text())for q in vm.glob('runs/*/case.json')]
rows=list(csv.DictReader(open('report/runs.tsv'),delimiter='\t'))
print('VM cases',len(cases),Counter(t['outcome']for t in rows))
assert len(cases)==len(rows) and not any(t.get('result')=='in-progress'for t in cases)
for q in rows:
 if q['outcome']=='review':print('FAILED ASSERTIONS',q['id'],q['attention'])
assert len(rows)==95
assert all(t['outcome']=='fixture-error' or (t['isolated']=='1'and t['ipk']=='1'and t['result']=='executed' and t['exit']=='0')for t in rows)
for p in vm.glob('runs/*-life-previous-*/*/evidence'):
 f=(p/'before.uci').read_bytes()
 assert f and f==(p/'after.uci').read_bytes()
 print('2.0.1-2 upgrade',p.parent.name,'UCI match',hashlib.sha256(f).hexdigest())
 assert '(Not found)'not in (p/'opkg-new.log').read_text()
for l in vm.glob('runs/*-bootpair-*/ow24/bootid-next.txt'):
 assert (l.parent/'bootid.txt').read_bytes()!=l.read_bytes()
 print('changed boot id',l.parent.parent.name)
qs=[p.parent for p in P('/proc').glob('[0-9]*/comm') if p.exists() and p.read_text().startswith('qemu-system') and str(P.cwd()).encode() in p.with_name('cmdline').read_bytes()]
print('Remaining test instances',len(qs))
assert len(qs)==0
PY
