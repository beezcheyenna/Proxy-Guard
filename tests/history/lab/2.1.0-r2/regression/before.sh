[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu; umask 077; export PGLABVER=2.1.0-r1; pids="";rc=0
for i in reader audit normal1 normal2;do
 export TEST_RELOAD=${i%[12]}
 python3 -Bu vm/repro/launch27.py is24 pwxr tproxy cold >before/logs/$i.log 2>&1 & pids="$pids $!"
done
for p in $pids;do wait "$p" ||rc=1;done
tail -n3 before/logs/*.log;exit "$rc"
