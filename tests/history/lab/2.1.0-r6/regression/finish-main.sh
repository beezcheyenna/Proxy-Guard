[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for f in suite matched matched2 review extras panels-when-ready; do
 while ! test -s "logs/$f.rc";do sleep 10;done
done
for f in build native checks hostverify matched matched2 review extras panels-when-ready udp-diag;do test "$(cat logs/$f.rc)" = 0 || { echo "$f failed";exit 1; };done
python3 -B report6.py --final >logs/report6.log
python3 -B verifyui.py >logs/screens.log
python3 -B collect-ui.py >>logs/screens.log
bash verify-package.sh >logs/verify-and-pack.log 2>&1 || { tail -6 logs/verify-and-pack.log; exit 1; }
python3 -B final-overview.py >logs/final-overview.log
cat logs/final-overview.log
date
