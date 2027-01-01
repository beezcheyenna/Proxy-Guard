[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
while test "$(grep -c 'guest installed' logs/cmp-b*.log 2>/dev/null|awk -F: '{n+=$NF}END{print n+0}')" -lt 4 && ! test -f logs/b.rc;do sleep 5;done
for k in dualock1 duaload1;do if test -s logs/$k.rc && test "$(cat logs/$k.rc)" != 0;then echo "$k requires inspection";exit 3;fi;done
rc=0
python3 -Bu run.py lock3:diaglock:4 load3:diagload:10 combo1:diagstress:4 load4:diagload:10 lock4:diaglock:4 combo2:diagstress:4 || rc=$?
exit "$rc"
