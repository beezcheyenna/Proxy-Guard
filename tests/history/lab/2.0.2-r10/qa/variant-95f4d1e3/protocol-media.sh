[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
set -eu;umask 077
old=${PG_LAB_ROOT}/projects/2.0.2-r9
cp -a "$old"/protocol .
(cd protocol;sha256sum -c SHA256SUMS)>logs/protocol-input.log
python3 -B - <<'PY'
from pathlib import Path as P
import json,hashlib
k='luci-app-proxy-guard'
p=P('protocol/manifest.json')
a=json.load(p.open())[k]; b=json.load(open('candidate/files.json'))[k]
print('manifest',a['version'],b['version'],len(a['files']),len(b['files']))
assert b['version']=='2.0.2-10'
print('changed',[f for f,h in a['files'].items() if b['files'].get(f)!=h])
p.write_text(json.dumps({k:b}))
s=P('protocol/SHA256SUMS')
s.write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  ./manifest.json\n' if l.endswith('  ./manifest.json\n') else l for l in s.read_text().splitlines(True)))
PY
(cd protocol;sha256sum -c SHA256SUMS)>logs/protocol-new.log
grep manifest logs/protocol-new.log
test ! -e checks/protocol-r10.raw
truncate -s 180M checks/protocol-r10.raw
mkfs.ext4 -Fq -m 0 -d protocol checks/protocol-r10.raw
sha256sum checks/protocol*.raw >checks/protocol-media.sha256
cp -a vm/protocol vm/protocol10
sed -i s/protocol.raw/protocol-r10.raw/ vm/protocol10/runner.py
