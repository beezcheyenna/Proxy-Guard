#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
mkdir -p tmp home
export PG_SOURCE="$PWD/frozen"
python3 -B offline.py python3 -B frozen/tools/check_docs.py
for test in ui_test.js setup_ui_test.js; do python3 -B offline.py node "frozen/tests/$test"; done
python3 -B offline.py node --check frozen/tests/native_browser_layout.js
python3 -B offline.py python3 -B - <<'PY'
from pathlib import Path as P
import hashlib,json,tarfile
mac=json.loads(P('mac.json').read_text())['expected']
def sha(x): return hashlib.sha256(x).hexdigest()
assert mac=={str(p.relative_to('frozen')):sha(p.read_bytes()) for p in P('frozen').rglob('*') if p.is_file()}
for ar in [P('../proxy-guard-source-2.0.0-r10-internal.tar.gz'),P('../candidate/proxy-guard-source-2.0.0-r10.tar.gz')]:
 with tarfile.open(ar) as f:
  assert all(m.isfile() or m.isdir() for m in f)
  expected=mac if 'internal' in ar.name else {k:mac[k] for k in P('../public.txt').read_text().splitlines()}
  actual={str(P(m.name).relative_to('Proxy-Guard-2.0.0')):sha(f.extractfile(m).read()) for m in f if m.isfile()}
  assert expected==actual and len(actual)==sum(m.isfile() for m in f)
  print('PASS',ar.name,len(actual),sha(ar.read_bytes()))
PY
