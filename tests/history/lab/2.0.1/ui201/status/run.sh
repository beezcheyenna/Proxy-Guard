#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
set -euo pipefail
cd ${PG_LAB_ROOT}/projects/2.0.1
umask 077
export CAP7=8 GROUP7="status-$1"
s="scripts/$2"
until test -s checks/locked.sha256; do sleep 4; done
test "$(sha256sum source.sha256|cut -d' ' -f1)" = '35820846f8033aa499c97fb5cd60dca4b62b59339ccd3ba9527ce2fab7091dab'
(cd src && sha256sum -c --quiet ../source.sha256)
(cd candidate && sha256sum -c --quiet SHA256SUMS)
test "$(sha256sum candidate/SHA256SUMS|cut -d' ' -f1)" = "$(cat checks/locked.sha256)"
test ! -e "status/$GROUP7.log"
sha256sum "$s/"*.py "$s/"guest/* "$s/"ui/* >status/"$GROUP7".sha256
bash lane.sh python3 -Bu "$s/runner.py" ow25 pwxr ui-current 2>&1 | tee "status/$GROUP7.log"
