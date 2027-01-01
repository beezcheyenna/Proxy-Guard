[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
while ! test -s logs/build.rc; do sleep 4;done
for n in build checks ack-test supervisor peer uc-src native;do test "$(cat logs/$n.rc)" = 0;done
(cd candidate;sha256sum -c SHA256SUMS)
cmp logs/server.sha256 logs/source.sha256
( cd src;sha256sum -c --quiet ../logs/source.sha256 )
python3 -Bu suite.py
