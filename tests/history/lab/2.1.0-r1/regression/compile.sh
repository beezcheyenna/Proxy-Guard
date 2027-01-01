[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
r=$PWD
w=$(cat logs/work)
test "$w" != "" && test "$w/src" -ef "$r/src"
(cd "$w"; export HOME="$w/home" TMPDIR="$w/tmp"
bash sdk.sh 24-x86_64 > "$r/logs/compile.log" 2>&1 || { tail -18 "$r/logs/compile.log"|cut -c1-180;exit 1; }
export STAGING_DIR=$(echo "$w"/sdk-24-x86_64/staging_dir/target-*)
python3 -B qa-package.py 24-x86_64 > "$r/logs/qa.log" 2>&1 || { tail -n12 "$r/logs/qa.log"|cut -c1-200;exit 1; })
bash scratch/probe-build
cp -a "$w/out" .
cp -a out/24-x86_64/native native
cp out/24-x86_64/{files.json,result.json,*.ipk,SHA256SUMS} candidate/
tail -2 logs/qa.log;date -u
