[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077;rc=0
for spec in 'is24 test' 'is24 clocktest';do
 set -- $spec
 python3 -Bu vm/life/$2.py "$1" fresh >"logs/retest-$2-$1.log" 2>&1 || rc=1
 tail -n1 "logs/retest-$2-$1.log"|cut -c1-90
done
exit "$rc"
