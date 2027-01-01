[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu -o pipefail
date
test "$(pgrep -fc '^qemu-system-x86_64 -name pgnice-'||:)" = '0'
(cd candidate;sha256sum -c SHA256SUMS)
(cd "$R/src";sha256sum --quiet -c ../logs/source.sha256)
python3 -B micro.py >logs/micro-totals.log
python3 -B query.py >logs/query-totals.log
python3 -B split.py >logs/split-totals.log
python3 -B history.py >logs/historic.log
python3 -B recalc.py >logs/verify-ns.log
python3 -B validate.py --final |tee logs/validate.log
mkdir -p "$U/ship"/{logs,report,raw,tools}
cp report/*.tsv report/*.json "$U/ship/report/"
cp logs/*.log logs/*.rc vm/logs/vm.jsonl "$U/ship/logs/"
cp "$R/logs/source.sha256" "$U/ship/logs/r7-source.sha256"
cp candidate/SHA256SUMS "$U/ship/logs/package.sha256"
cp --parents *.sh *.py vm/*/{vmguard,runtime,route}.py vm/qa/{check,bench,query,split}.py vm/*/client/measure.py src/*.{c,py,cpart} src/{cc-env,build-*,make-bench,*-build,compile-cross} "$U/ship/tools/"
cp "$T"/comparison/meter2.c "$T"/net/watch-net.c "$U/ship/tools/"
find vm/runs net/runs -type f -print0|LC_ALL=C sort -z|xargs -0 sha256sum >"$U/ship/raw/samples.sha256"
wc -l "$U/ship/raw/samples.sha256"
tar -cf - vm/runs net/runs |xz -2 -T2 >"$U/ship/raw/evidence.tar.xz"
mkdir -p "$U/unpack"
tar -xf "$U/ship/raw/evidence.tar.xz" -C "$U/unpack"
(cd "$U/unpack";sha256sum -c --quiet "$U/ship/raw/samples.sha256")
(cd "$U/ship";find . -type f -print0 |LC_ALL=C sort -z|xargs -0 sha256sum)>"$U/checksums"
cp -p "$U/checksums" "$U/ship/transfer.sha256"
(cd "$U/ship";sha256sum -c --quiet transfer.sha256;tar -cf "$U/nice.tar" .)
(cd "$U";du -h nice.tar;sha256sum nice.tar)
date
