[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
[ -f candidate/result.json ] && (cd candidate;sha256sum -c SHA256SUMS)
export PGLABVER=2.1.0-r1
pids="";rc=0
for seq in 'is24 pwxr redirect toggle' 'ow24 pwsr tproxy toggle' 'is24 pwsr redirect upgrade' 'ow24 pwxr tproxy upgrade' 'is24 pwxr tproxy cold' 'ow24 pwsr redirect cold';do
 set -- $seq
 python3 -Bu vm/life/launch27.py "$@" >"pw27/logs/$1-$2-$3-$4.log" 2>&1 &
 pids="$pids $!"
done
for p in $pids;do wait "$p" || rc=1;done
tail -n4 pw27/logs/*.log
exit "$rc"
