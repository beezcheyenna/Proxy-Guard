[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
waitcount(){
 until test -f "$1" && [ "$(grep -cE "$2" "$1" ||:)" -ge "$3" ];do sleep 4;done
}
python3 -Bu scheduler.py init
(waitcount logs/pilot.out ' [0-9]+$' 3; python3 -Bu scheduler.py 3) & a=$!
(
 waitcount logs/pilot.out ' [0-9]+$' 4
 sha=$(cut -d' ' -f1 kit/SHA256SUMS)
 rc=0
 (cd guard;PG_CAP=7 PG_JOBS=1 bash run-tests "$PWD/candidate/$sha" "$sha" guard guardblocked monitor stoppedguard stoppedmonitor offlive >campaign.log 2>&1) || rc=$?
 echo "guard $rc" >>logs/stages.out
 python3 -Bu scheduler.py 1
) & b=$!
(
 waitcount logs/screens.out '^.* ui ' 1
 python3 -Bu scheduler.py duet
) & c=$!
(
 waitcount logs/screens.out '^.* ui ' 2
 python3 -Bu scheduler.py 2
) & d=$!
for pid in "$a" "$b" "$c" "$d";do wait "$pid";done
