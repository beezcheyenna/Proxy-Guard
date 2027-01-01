#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
bash scripts/pull-results.sh >checks/pull-final.log 2>&1
python3 -B scripts/concurrency.py | tee checks/concurrency.log
python3 -B scripts/packets.py >checks/packets.log
python3 -B scripts/windows.py >checks/windows.log
bash scripts/immutability.sh >checks/read-only.log
python3 -B scripts/results-check.py --final >checks/summary.log
cat checks/summary.log
python3 -B scripts/after-reload.py >checks/restart.log
python3 -B scripts/first-pass-validation.py | tee checks/exception-review.log
