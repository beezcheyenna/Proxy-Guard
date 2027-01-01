[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu -o pipefail
umask 077
date -u
test -e logs/c.rc
if pgrep -f '^qemu-system-x86_64 -name pgr7test-' >/dev/null;then echo 'Waiting for VMs';exit 4;fi
(cd "$R/ipk" && sha256sum -c SHA256SUMS)
(cd "$R6/ipk" && sha256sum -c SHA256SUMS)
cmp "$R"/ipk/*.ipk candidate/*.ipk
cmp "$R6"/ipk/*.ipk "$R6"/candidate/*.ipk
for group in matched fwproof load5;do diff -qr "$R/vm/$group/client" "vm/$group/client";done
(cd "$R/src" && sha256sum --quiet -c ../logs/source.sha256)
python3 -B read.py --final >logs/all.log
python3 -B more.py --final >logs/summary.log
python3 -B netstats.py --final >logs/netstats.log
python3 -B proof.py --final |tee logs/proof.log
du -sh "$V"/raw
test -d "$V/raw"
(cd "$V/raw";find . -type f -print0|LC_ALL=C sort -z|xargs -0 sha256sum)>"$V/files.sha256"
(cd "$V/raw";tar -cf - .|xz -2 -T2 >"$V/runs.tar.xz")
mkdir -p "$V/restored"
tar -xf "$V/runs.tar.xz" -C "$V/restored"
(cd "$V/restored";sha256sum --quiet -c ../files.sha256;find . -type f -print0|LC_ALL=C sort -z|xargs -0 sha256sum)>"$V/restored.sha256"
cmp "$V/files.sha256" "$V/restored.sha256"
wc -l "$V/files.sha256"
(cd "$V";sha256sum files.sha256 runs.tar.xz >raw.sha256)
mkdir -p "$V/shipment"/{programs,raw,logs,report}
cp -p "$V"/{runs.tar.xz,files.sha256,raw.sha256} "$V/shipment/raw/"
cp -p report/*.tsv "$V/shipment/report/"
cp -p logs/*.rc logs/*.log vm/logs/vm.jsonl "$V/shipment/logs/"
cp -p "$R/logs/source.sha256" "$V/shipment/logs/r7-source.sha256"
cp -p "$R/ipk/SHA256SUMS" "$V/shipment/logs/r7-ipk.sha256"
cp -p "$R6/ipk/SHA256SUMS" "$V/shipment/logs/r6-ipk.sha256"
cp -p *.py *.sh "$V/shipment/programs/"
cp --parents -p net/{*.sh,*.c} comparison/{runner.py,meter2.c,compile2.sh} dual/{meter3.c,meter4.c,*.sh,*.py} vm/*/{route.py,runtime.py,vmguard.py,client/measure.py} "$V/shipment/programs/"
(cd "$V/shipment";find . -type f -print0|LC_ALL=C sort -z|xargs -0 sha256sum)>"$V/manifest-shipment"
cp -p "$V/manifest-shipment" "$V/shipment/transfer.sha256"
(cd "$V/shipment";sha256sum -c --quiet transfer.sha256;tar -cf "$V/results.tar" .)
(cd "$V";sha256sum results.tar;du -h results.tar)
date -u
