[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for i in 0 6;do
 (r=0;python3 -Bu vm/qa/bench.py "$i" "$1" "$2"||r=$?;echo "$r" >logs/micro"$i"-"$2".rc) >logs/micro"$i"-"$2".log 2>&1 &
done
wait
