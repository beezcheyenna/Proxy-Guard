[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
export NODE_PATH="${NODE_PATH:?Specify the lab browser modules}"
for item in scripts/checkviews.py scripts/checkbox.py scripts/measure.py scripts/dialogs.py 截图检查.py scripts/gallery.py scripts/screen-diff.py scripts/review.py; do python3 -B "$item" >"checks/$(basename "$item").log";done
python3 -B scripts/cases.py --all
node scripts/verify.cjs
