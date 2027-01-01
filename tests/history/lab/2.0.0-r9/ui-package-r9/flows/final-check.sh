#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
cd "$(dirname "$0")/.."
umask 077
python3 -B flows/read.py
for script in timeline results pair shots edges; do python3 -B "flows/$script.py"; done
python3 -B flows/verify.py > flows/verify.log
cat flows/verify.log
python3 -B - <<'PY'
from pathlib import Path as P
import hashlib,json,csv
with P('flows/快照.tsv').open('w') as f:
 w=csv.writer(f,delimiter='\t');w.writerow(['编号','运行目录','脚本目录','runner.py','vmguard.py','ui_run.py','ui/check.cjs','guest/init.sh','命令日志'])
 for r in json.loads(P('flows/index.json').read_text()):
  kit=P(r['kit'])
  w.writerow([r['id'],'runs/'+r['case'],kit,*[hashlib.sha256((kit/n).read_bytes()).hexdigest()for n in ('runner.py','vmguard.py','ui_run.py','ui/check.cjs','guest/init.sh')],'logs/'+r['id']+'.log'])
PY
