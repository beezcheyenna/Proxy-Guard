#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail; umask 077
export CAP7=8 GROUP7=reader
cd "$(dirname "$0")"
until [ "$(grep -h ' executed$' logs/pkg-grid-*-a.log |wc -l)" = 6 ];do sleep 5;done
bash measure.sh
test "$(wc -l <analysis/UI实测矩阵.csv)" -eq 1231
bash lane.sh python3 -Bu viewer_check.py |tee logs/reader.log
