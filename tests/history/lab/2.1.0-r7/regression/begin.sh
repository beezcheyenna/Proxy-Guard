[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
bash compile.sh >logs/sdk.log 2>&1 || { echo 1 >logs/compile.rc; exit 1; }
echo 0 >logs/compile.rc
bash build.sh candidate 
