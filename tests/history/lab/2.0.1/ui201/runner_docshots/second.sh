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
export CAP7=8 GROUP7=docshots-02
until test -s checks/locked.sha256;do sleep 4;done
test "$(cat checks/locked.sha256)" = "$(sha256sum candidate/SHA256SUMS|cut -d' ' -f1)"
(cd candidate && sha256sum -c --quiet SHA256SUMS)
set -C
(date -u; bash lane.sh python3 -Bu scripts/docshots2/runner.py ow25 pwxr ui-docshots) 2>&1 |tee "logs/$GROUP7.log"
