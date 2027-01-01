[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu; umask 077; date -u
python3 -B r10results.py
python3 -B - <<'PY'
from pathlib import Path as P
import json,csv
runs=list(csv.DictReader(open('report/runs.tsv'),delimiter='\t'))
expected={row[0]for row in json.load(open('logs/queue.json'))}|{'extra-restart','life-ow24-fresh','trace-guard','matrix-ow24-p2x','life-ow24-diag-recheck'}
valid=[row['id']for row in runs if row['outcome']=='pass']
assert set(valid)==expected and len(valid)==90,(expected-set(valid),len(valid))
assert [q['id'] for q in runs if q['outcome']!='pass']==['life-ow24-diagnostic']
assert all(q['exit']=='0' and q['isolated']=='1' and q['ipk']=='1' for q in runs)
assert all(q['good']=='1' for q in csv.DictReader(open('report/checks.tsv'),delimiter='\t'))
assert len(json.load(open('guard/results/ac2a845f0fdd3738507b26fbe5a77ad7fbc4291e0d4080b803ec65951e78a905/summary.json'))['results'])==6
for root in [P('vm'), *[P(n)/'vm'for n in ('guard','ui','extra','narrow','restore','delay','latency')]]:
 assert not any(x.is_dir()for x in (root/'staging').iterdir()),root
 records=[json.loads(r)for r in (root/'logs/vm.jsonl').read_text().splitlines()]
 starts={e['pid']for e in records if e['event']=='boot'}
 exits={e['pid']for e in records if e['event']=='exited' and e['rc']==0}
 assert exits==starts
 assert max(e['count']for e in records)<=8
 print(str(root),len(starts),len(exits))
print('PASS all planned tests, guest exits, isolated network configuration and IPK binding')
PY
test ! -e ipk
mkdir -p checks/before
cp logs/{tools,setup_ui_test,ui_test,i18n_test,docs}.log checks/before/
bash build.sh ipk >logs/rebuild.log 2>&1 || { tail -15 logs/rebuild.log;exit 1; }
cmp candidate/*.ipk ipk/*.ipk
cmp candidate/SHA256SUMS ipk/SHA256SUMS
cmp ipk/files.json candidate/files.json
echo 'ac2a845f0fdd3738507b26fbe5a77ad7fbc4291e0d4080b803ec65951e78a905  ipk/luci-app-proxy-guard_2.0.2-10_x86_64.ipk'|sha256sum -c -
cat logs/rebuild.log |tail -6;tail -4 logs/tools.log;date -u
