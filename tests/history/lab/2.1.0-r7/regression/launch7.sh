[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
umask 077
run(){
 local name=$1
 shift
 (rc=0; echo "$(date -u +%FT%TZ)" start "$name"; "$@" >"logs/$name.log" 2>&1 || rc=$?; echo "$rc" >"logs/$name.rc";echo "$(date -u +%FT%TZ)" end "$name" "$rc") &
}
stage(){
 local target=$1
 while test "$(grep -c ' end ' logs/jobs.log || :)" -lt "$target" && ! test -s logs/suite.rc;do sleep 7;done
}
while ! test -s logs/build.rc;do sleep 3;done
for n in build checks native isolated-signal ack-test supervisor peer uc-src scan-src;do test "$(cat logs/$n.rc)" = 0 || { echo "failed $n";exit 1; };done
cmp logs/source.sha256 logs/server.sha256
cmp logs/scan-src.log "$R6"/logs/scan-src.log
bash hostverify.sh >logs/hostverify.log 2>&1 || { echo 1 >logs/hostverify.rc;exit 1; }
echo 0 >logs/hostverify.rc
(cd candidate;sha256sum -c SHA256SUMS)
cmp native/proxy_guard_observe.so "$A"/native/proxy_guard_observe.so
cmp native/proxy_guard_native.so "$R6"/native/proxy_guard_native.so
echo "verified"
run matched bash comparison/first.sh
sleep 4
(bash launch.sh >logs/jobs.log 2>&1 && echo 0 >logs/suite.rc || echo 1 >logs/suite.rc)&
run matched2 bash comparison/second.sh
run extras bash extras.sh
run panels-when-ready bash panels-when-ready.sh
stage 10
run udp-diag python3 -Bu vm/life/udp-observed.py is24 fresh
stage 16
run review bash review.sh
stage 29
run diagstate python3 -Bu vm/statediag/route.py is24 pwxr candidate ss 6
stage 36
for rev in 6 7;do
 run offset-$rev env CMPREV=$rev python3 -Bu vm/verified88/route.py ow24 p2s candidate tproxy 6
done
stage 41
run echchecks python3 -Bu vm/life/echchecks.py is24 upgrade
wait
date -u
