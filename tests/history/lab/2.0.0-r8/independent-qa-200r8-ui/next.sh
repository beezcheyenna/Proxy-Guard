#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
cd "$(dirname "$0")"
umask 077
export CAP7=8
for fw in "$@"; do
 export GROUP7="matrix-$fw"
 while [ "$(awk '/MemAvailable:/{print $2}' /proc/meminfo)" -lt 12582912 ] || [ "$(cut -d. -f1 /proc/loadavg)" -gt 21 ];do sleep 8;done
 python3 -Bu scripts/later/runner.py "$fw" none ui-grid zh-CN fa-IR ru-RU ja-JP en-US 2>&1 | tee -a logs/"$GROUP7".log || echo "inspect $fw"
done
