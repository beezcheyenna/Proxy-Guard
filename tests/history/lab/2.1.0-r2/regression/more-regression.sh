[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
pids="";rc=0
for kind in extended strict27;do
 for round in 1 2; do
  python3 -Bu vm/$kind/launch27.py is24 pwxr tproxy cold >logs/extra-$kind-$round.log 2>&1 & pids="$pids $!"
 done
done
for p in $pids;do wait "$p" || rc=1;done
tail -n1 logs/extra-*.log|cut -c1-124;exit "$rc"
