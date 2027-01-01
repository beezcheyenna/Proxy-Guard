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
cd ${PG_LAB_ROOT}/projects/2.0.1
export CAP7=8 GROUP7=six-status-${1:-a}
s=${2:-scripts/status6}
test ! -e status6/"$GROUP7".log
test -s checks/locked.sha256
(cd src && sha256sum -c --quiet ../source.sha256)
(cd candidate && sha256sum -c --quiet SHA256SUMS)
test "$(sha256sum candidate/SHA256SUMS|cut -d' ' -f1)" = "$(cat checks/locked.sha256)"
sha256sum source.sha256 candidate/SHA256SUMS "$s/"*.py "$s/"guest/* "$s/"ui/* > status6/"$GROUP7".sha256
bash lane.sh python3 -Bu "$s/runner.py" ow25 pwxr ui-current 2>&1 | tee status6/"$GROUP7".log
