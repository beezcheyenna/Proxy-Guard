[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
export PGVER=r10 CAP7=8
checkguard(){
 while [ "$(grep -c ' executed$' guard/campaign.log ||true)" -lt 6 ];do sleep 8;done
}
ui_follow(){
 fw=$1
 while ! grep -qs ' executed$' ui/logs/active-"$fw"-*.log;do sleep 7;done
 echo "$(date -u +%T) $fw second" >>logs/stages.out
 (cd narrow;bash run pilot "$fw" >"$fw.out" 2>&1)
 (cd extra;bash run pilot "$fw" >"$fw.out" 2>&1)
 if [ "$fw" = is24 ];then suites='timing dialogs save';else suites='timing dialogs';fi
 (cd ui;bash run "$suites" "$fw" >"second-$fw.out" 2>&1)
 echo "$(date -u +%T) $fw complete" >>logs/stages.out
 if [ "$fw" = ow24 ];then python3 -Bu scheduler.py duet;else python3 -Bu scheduler.py 2;fi
}
ui_follow is24 & a=$!
ui_follow ow24 & b=$!
(
 rc=0;GROUP7=network-protocols-r10 python3 -Bu vm/protocol10/runner.py ow24 pwxr extras >logs/protocol-retest.log 2>&1 || rc=$?
 echo "$(date -u +%T) protocol-retest $rc" >>logs/stages.out
 checkguard
 python3 -Bu scheduler.py 1
) & c=$!
(
 while [ "$(wc -l <logs/start.out)" -lt 14 ];do sleep 10;done
 python3 -Bu scheduler.py 1
) & d=$!
(
 while [ "$(wc -l <logs/matrix.out)" -lt 20 ];do sleep 10;done
 python3 -Bu scheduler.py 2
) & e=$!
for n in "$a" "$b" "$c" "$d" "$e";do wait "$n";done
