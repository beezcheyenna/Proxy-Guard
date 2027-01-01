#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu -o pipefail
umask 077
cd "$(dirname "$0")"
export CAP7=6
for fw in "$@"; do
  export GROUP7="matrix-$fw"
  if [[ $fw = *-bs ]]; then kit=bs; else kit=matrix; fi
  python3 -Bu "scripts/$kit/runner.py" "${fw%-bs}" none ui-grid zh-CN fa-IR ru-RU ja-JP en-US 2>&1 | tee -a logs/"$GROUP7".log || echo "inspect $fw"
done
