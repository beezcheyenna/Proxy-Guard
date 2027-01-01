#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
set -euo pipefail
cd ${PG_LAB_ROOT}/projects/2.0.0-r10
umask 077
sha256sum --quiet -c net/pinned.sha256
python3 -B net/review.py
python3 -B net/timing.py
rc=0
python3 -B net/coverage.py --final >net/coverage-final.log 2>&1 || rc=$?
echo "exit $rc" >>net/coverage-final.log
python3 -B net/paths.py
python3 -B net/assess.py
python3 -B net/reloads.py
python3 -B net/permit.py --final
python3 -B net/detail.py
python3 -B net/closed.py
python3 -B net/collect.py
for i in net/evidence/net-*/all-files.sha256;do sha256sum -c --quiet "$i";done
python3 -B net/report.py
python3 -B - <<'PY'
import re,hashlib
from pathlib import Path as P
s=P('net/网络回归.md').read_text()
links=re.findall(r'\]\(([^()]+)\)',s)
assert all((P('net')/path).is_file() for path in links)
files=sorted([path for d in [P('scripts/net'),P('net')] for path in d.rglob('*') if path.is_file() and path.name!='NET-SHA256SUMS'])
with P('net/NET-SHA256SUMS').open('w') as f:
 for path in files:f.write(hashlib.sha256(path.read_bytes()).hexdigest()+'  '+str(path)+'\n')
print('links',len(links),'files',len(files))
PY
sha256sum --quiet -c net/NET-SHA256SUMS
sha256sum net/NET-SHA256SUMS
