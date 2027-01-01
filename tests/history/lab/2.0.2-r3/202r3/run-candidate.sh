[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for i in $(seq 1 220); do
 if test -s r3/out/25-x86_64/result.json && test -s r3/out/24-x86_64/result.json; then break;fi
 sleep 2
done
test -s r3/out/25-x86_64/result.json
test -s r3/out/24-x86_64/result.json
(cd r3/src; sha256sum -c --quiet ../logs/source.sha256)
bash lab-package.sh r3 "$PWD/r3" | tee logs/prepare.log
test -f r3/checks/locked.sha256
bash tls.sh & t=$!
bash series.sh r3 10 3 1 & s=$!
rc=0
wait "$t" || rc=1
bash extra.sh & x=$!
wait "$s" || rc=1
wait "$x" || rc=1
exit $rc
