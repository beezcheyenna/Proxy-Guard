[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
name="$1"
bash sdk.sh "$name" >logs/"$name".log 2>&1 || { tail -20 logs/"$name".log; exit 1; }
export STAGING_DIR=$(echo "$PWD"/sdk-"$name"/staging_dir/target-*)
python3 -B qa-package.py "$name" >logs/qa-"$name".log 2>&1 || { tail -15 logs/qa-"$name".log; exit 1; }
tail -1 logs/qa-"$name".log
