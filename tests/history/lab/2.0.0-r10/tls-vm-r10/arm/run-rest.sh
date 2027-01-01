#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
cd "$(dirname "$0")"
export TMPDIR="$PWD/tmp" HOME="$PWD/home"
test -s reference.json; test -e ../READY
until test $(find runs -name case.json |wc -l) -ge 4; do sleep 3; done
python3 -Bu matrix-upgrade.py upgrade || echo 'inspect upgrade failures'
python3 -Bu matrix.py fresh 24-a53 25-a53 24-a72 25-a72 || echo 'inspect fresh failures'
