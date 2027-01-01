[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
date -u;set -eu;bash review.sh --final;python3 anomaly.py >proof/exceptions.log
python3 - <<'PY'
from pathlib import Path as P
import csv, json, os,hashlib
from collections import Counter
r=list(csv.DictReader(open('proof/retest.tsv'),delimiter='\t'))
print('counts',Counter((x['code'],x['probe'])for x in r))
print('scheduler',Counter((x['step_sched'],x['probe']) for x in r if x['code']=='paired'))
print('multiple',[(x['vm'],x['trial'],x['events']) for x in r if int(x['events'])>1])
print('stock ipk',hashlib.sha256(next(P('candidate').glob('*.ipk')).read_bytes()).hexdigest())
assert not any(d.is_dir() for d in P('vm/staging').iterdir())
assert not any((P(os.environ['RAM'])/'machine').iterdir())
running=[]
for p in P('/proc').glob('[0-9]*/cmdline'):
 try:
  data=p.read_bytes().split(b'\x00')
  if data and b'qemu-system' in data[0] and any(v.startswith(b'pg5cut-')for v in data[1:]):running.append(str(p))
 except OSError:pass
assert not running
print('VMs left',running)
PY
python3 exportproof.py; (cd proof;sha256sum --check --quiet SHA256SUMS);date -u
