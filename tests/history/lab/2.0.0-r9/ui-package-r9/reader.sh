#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
cd "$(dirname "$0")"
umask 077
while ! grep -qE ' (executed|incomplete)$' logs/pkg-grid-im25-a.log 2>/dev/null;do sleep 10;done
bash review-ui.sh
test "$(wc -l <analysis/UI实测矩阵.csv)" = 1231
python3 -Bu viewer_check.py 2>&1 | tee logs/reader.log

