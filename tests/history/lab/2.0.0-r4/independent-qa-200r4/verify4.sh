[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
python3 -B extras/schedule/analyze.py >report/schedule.log
python3 -B extras/schedule/boundary.py >report/boundaries.log
python3 -B extras/listproof/score.py --save >report/key.log
python3 -B extras/ui4/score4.py --save >report/uicheck.log
python3 -B extras/ui4/switch_full.py >report/swap.log
python3 -B review4.py "$@"
python3 -Bu inventory4.py "$@"
python3 -B evidence4.py "$@"
python3 -Bu correlate4.py
python3 -Bu publish4.py "$@"
date -u
