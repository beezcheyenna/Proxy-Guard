[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
while ! test -f logs/finish.rc;do sleep 7;done
# The first-pass gate records nonzero when any group needed a new VM.
# Require the original result and the matching successful retest.
for name in native checks build ack-test peer supervisor uc-src hostverify diagstate cmpretry udp-diag echretry review matched panels-when-ready;do
 test "$(cat logs/$name.rc)" = 0 || { echo "$name check";exit 1; }
done
python3 -B report6.py --final >logs/report6.log
python3 -B assess.py --final >logs/assess.log
python3 -B verifyui.py >logs/screens.log
python3 -B collect-ui.py >>logs/screens.log
bash verify-package.sh >logs/verify-and-pack.log 2>&1 || { tail -9 logs/verify-and-pack.log;exit 1; }
python3 -B final-overview.py >logs/final-overview.log
python3 -B focus/ipk-diff.py >logs/compare-ipk.log
grep -qx 'CHECKS AND PACKAGING COMPLETE' logs/verify-and-pack.log
cat logs/final-overview.log;cat logs/screens.log |tail -3
date
