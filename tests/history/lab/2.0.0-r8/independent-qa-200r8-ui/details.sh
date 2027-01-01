#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
cd "$(dirname "$0")"
umask 077
export CAP7=8
for arg in "$@";do
 kit="${arg%.*}"; fw="${arg#*.}"
 export GROUP7="extra-$kit-$fw"
 python3 -Bu scripts/"$kit"/runner.py "$fw" none ui-grid 2>&1 |tee -a logs/"$GROUP7".log || echo "inspect $arg"
done
