#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
test "$PWD" = ${PG_LAB_ROOT}/projects/2.0.1
export CAP7=8 GROUP7="six-guide-$1"
python3 -B guide6/labels.py
python3 -B guide6/scope.py
node --check scripts/guide6/ui/check.cjs
bash lane.sh python3 -Bu scripts/guide6/runner.py is24 none ui-guide6
