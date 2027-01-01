[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
umask 077
export PGLABVER=2.0.2-r20
typ=$1
rc=0
pids=""
for fw in is24 ow24; do
  python3 -Bu vm/life/integration.py "$fw" "$typ" >"logs/$fw-$typ.log" 2>&1 &
  pids="$pids $!"
done
for x in $pids; do wait "$x" || rc=1; done
for fw in is24 ow24; do tail -5 "logs/$fw-$typ.log" |cut -c1-170;done
exit "$rc"
