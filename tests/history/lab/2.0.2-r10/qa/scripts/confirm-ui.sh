[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu;umask 077
export NODE_PATH="${NODE_PATH:?Specify the lab browser modules}"
python3 -B scripts/narrow.py
node scripts/tiny.cjs
bash scripts/verify-add.sh >checks/extra-full.log 2>&1
bash scripts/verify-main.sh >checks/primary.log 2>&1
python3 -B scripts/allshots.py
(cd output && shasum -a 256 -c ../checks/all-screenshots.sha256 >../checks/images-verified.log)
node scripts/verifyall.cjs
