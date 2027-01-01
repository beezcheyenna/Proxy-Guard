#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
set -eu -o pipefail
umask 077
cd ${PG_LAB_ROOT}/projects/2.0.0-r9
exec 9>>net/dispatch.lock
flock -x 9
tail -n1 net/net-G.log | grep -E ' bootpair[^ ]+ executed$|-[a-f0-9]{8} executed$'
python3 -B net/closed.py
sha256sum --quiet -c net/pinned.sha256
mapfile -t args < <(awk '$1=="D"{for(i=2;i<=NF;i++)print $i}' net/commands)
test "${args[*]}" = "is24 pwxr restart vless tcp ping observed"
test ! -e net/net-D2.log
printf 'D2 %s\n' "${args[*]}" >net/commands-repeat
bash net/run.sh D2 "${args[@]}"
