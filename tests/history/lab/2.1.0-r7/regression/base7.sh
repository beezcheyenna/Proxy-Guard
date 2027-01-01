[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
run(){
 local name=$1
 shift
 (rc=0; "$@" >"logs/$name.log" 2>&1 || rc=$?; echo "$rc" >"logs/$name.rc";echo "$(date -u +%FT%TZ)" "$name" "$rc") &
}
run checks bash checks.sh
run native bash run-native
run isolated-signal bash scratch/isolated-signal.sh
run ack-test bash ack-test.sh
run supervisor bash supervisor.sh
run peer bash peer.sh
run uc-src bash uc-host.sh src
run scan-src python3 -B scan.py src
wait

