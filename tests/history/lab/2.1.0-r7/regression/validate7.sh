[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
for name in compile native checks build ack-test peer supervisor uc-src hostverify review isolated-signal scan-src;do test "$(cat logs/$name.rc)" = 0 || { echo "bad: $name";exit 1; }; done
test "$(grep -c ' end ' logs/jobs.log)" -eq 74
python3 -B report6.py --final >logs/report7.log
python3 -B follow/verify.py --final >logs/follow-analysis.log
python3 -B assess.py --final >logs/assess.log
python3 -B focus7.py --final >logs/manager.log
python3 -B cpu7/verify.py --final >logs/extended-cpu.log
python3 -B verifyui.py >logs/screens.log
python3 -B collect-ui.py >>logs/screens.log
bash verify-package.sh >logs/verify-and-pack.log 2>&1 || { tail -13 logs/verify-and-pack.log;exit 1; }
python3 -B final-overview.py >logs/final-overview.log
python3 -B focus/ipk-diff.py >logs/compare-ipk.log
grep -qx 'CHECKS AND PACKAGING COMPLETE' logs/verify-and-pack.log
cmp native/proxy_guard_observe.so "$A"/native/proxy_guard_observe.so
cmp native/proxy_guard_native.so "$R6"/native/proxy_guard_native.so
cmp native/proxy-guard-core "$R6"/native/proxy-guard-core
cmp logs/scan-src.log "$R6/logs/scan-src.log"
for f in native/*; do readelf -lW "$f"|awk '$1=="GNU_STACK"&&$7=="RW"{n++}END{exit(n!=1)}';done
(cd ipk;sha256sum -c SHA256SUMS)
cat logs/compare-ipk.log;tail -3 logs/screens.log
date -u
