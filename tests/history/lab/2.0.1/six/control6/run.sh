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
test -r checks/locked.sha256
test -r scripts/control6/ui/check.cjs
test -d runs
case "$1" in ow25|is24) : ;; *) exit 2;; esac
test ! -e "control6/$1-a.log"
export GROUP7=six-controls-"$1"-a CAP7=8 
bash lane.sh python3 -Bu scripts/control6/runner.py "$1" none ui-six-controls | tee "control6/$1-a.log"

