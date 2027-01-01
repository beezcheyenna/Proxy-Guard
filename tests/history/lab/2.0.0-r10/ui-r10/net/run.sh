#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
set -e
set -o pipefail
umask 077
cd ${PG_LAB_ROOT}/projects/2.0.0-r10
export CAP7=8 GROUP7=net-$1; shift
runfile=net/$GROUP7.log
set -o noclobber
(cd candidate && sha256sum -c --quiet SHA256SUMS)
sha256sum --quiet -c net/pinned.sha256
{ date -u; uptime; df -h /data; free -h; qemu-system-x86_64 --version; echo "GROUP7=$GROUP7 CAP7=$CAP7 python3 -Bu scripts/net/runner.py $*"; sha256sum scripts/net/{*.py,guest/*}; } > "$runfile"
python3 -Bu scripts/net/runner.py "$@" 2>&1 | tee -a "$runfile"
