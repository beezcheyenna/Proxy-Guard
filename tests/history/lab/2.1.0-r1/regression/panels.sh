[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
cd ui;export PYTHONDONTWRITEBYTECODE=1
rc=0
for fw in is24 ow24; do
 python3 -B -c 'import sys;sys.path.insert(0,"vm/life");import vmguard; vmguard.waitbelow(7)'
 bash run pair "$fw" > "logs/driver-$fw.log" 2>&1 || rc=1
 echo "panel $fw $rc"
done
exit "$rc"
