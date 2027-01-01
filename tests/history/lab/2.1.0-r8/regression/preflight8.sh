[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for p in boundary recovery verify-cases latency thread-check details scheduled collect27 check-first;do
 echo "Checking $p"
 if python3 -B "$p.py" --final >"logs/pre-$p.log" 2>&1;then echo "passed $p";else tail -5 "logs/pre-$p.log"|cut -c1-160;fi
done
