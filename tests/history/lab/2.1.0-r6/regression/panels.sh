[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
cd ui
export PYTHONDONTWRITEBYTECODE=1
python3 -B -c 'import sys;sys.path.insert(0,"vm/life");import vmguard;vmguard.waitbelow(5)'
bash run pair is24 ow24
