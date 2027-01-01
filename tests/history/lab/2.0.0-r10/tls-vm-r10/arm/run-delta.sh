#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
umask 077
cd "$(dirname "$0")"
export HOME="$PWD/home" TMPDIR="$PWD/tmp" ARM_WORKERS=2
test -f ../READY
python3 -B - <<'PY'
import time,json
from pathlib import Path as P
for _ in range(220):
 result={}
 for f in P('runs').glob('*/case.json'):
  m=json.loads(f.read_text()); r=m[m['fw']]
  if r.get('finished') and r.get('result')=='executed':result[(m['fw'],r['chip'])]=1
 if len(result)==8:
  print('fresh suite complete',time.strftime('%FT%TZ',time.gmtime()),flush=True)
  break
 time.sleep(4)
else:raise RuntimeError('check remaining fresh cases')
PY
python3 -Bu matrix-delta.py delta
