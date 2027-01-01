[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
umask 077;export CAP7=8
test ! -e logs/restart-pair.out
starttrial(){
 export GROUP7="$1" PGVER="$2"
 rc=0;date -u +"%T $GROUP7 begin" >>logs/steps
 python3 -Bu "vm/$3/runner.py" ow24 p2x restart vless tcp >"logs/$GROUP7.log" 2>&1 || rc=$?
 date -u +"%T $GROUP7 end $rc" >>logs/steps
 echo "$GROUP7 $rc" >>logs/restart-pair.out
}
starttrial reference-restart-r8 r8 control8 & a=$!
starttrial recheck-restart-r9 r9 rig & b=$!
wait "$a";wait "$b";cat logs/restart-pair.out
