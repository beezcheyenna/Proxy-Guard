[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu; umask 077
rc=0;pids=
for i in pwxr pwsr;do
 mode=tproxy;test "$i" = pwxr || mode=redirect
 python3 -Bu vm/rebooted/launch27.py is24 "$i" "$mode" cold >boots/logs/r2-$i.log 2>&1 & pids="$pids $!"
done
for p in $pids;do wait "$p"||rc=1;done
tail -n3 boots/logs/r2-*.log|cut -c1-155;exit "$rc"
