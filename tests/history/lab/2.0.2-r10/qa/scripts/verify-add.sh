[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
export NODE_PATH="${NODE_PATH:?Specify the lab browser modules}"
python3 -B scripts/extra-checkviews.py >checks/extra-views.log
python3 -B scripts/extra-checkbox.py
python3 -B scripts/extraverify.py
python3 -B scripts/extra-gallery.py
node scripts/extra-verify.cjs
