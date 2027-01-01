[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
test -s logs/assess.log
test -s logs/final-overview.log
grep -qx 'CHECKS AND PACKAGING COMPLETE' logs/verify-and-pack.log
( cd "$W/raw";find . -type f -print0|LC_ALL=C sort -z|xargs -0 sha256sum) >"$W/data-files.sha256"
( cd "$W/raw";tar cf - .|xz -T2 -2 > "$W/runs.tar.xz")
mkdir -p "$W/check-archive"
tar -xf "$W/runs.tar.xz" -C "$W/check-archive"
( cd "$W/check-archive";sha256sum -c --quiet ../data-files.sha256; find . -type f -print0|LC_ALL=C sort -z|xargs -0 sha256sum ) >"$W/restored.sha256"
cmp "$W/data-files.sha256" "$W/restored.sha256"
cp -p "$W"/{runs.tar.xz,data-files.sha256} .
(sha256sum runs.tar.xz data-files.sha256 >archive.sha256; sha256sum -c archive.sha256)
echo "original files"; wc -l data-files.sha256
mkdir -p "$W/verified"/{checks,logs,measurement}
cp -a report/*tsv report/*.json "$W/verified/"
cp -p logs/{verify-and-pack,final-ipk,final-overview,hostverify,assess,report6,screens,contents,compare-ipk,matched,matched2,cmpretry,jobs,extras,diagstate,udp-diag,echchecks,echchecks-retry1,retries-first,retries-load,is24-fresh,is24-fresh-retry1,load-is24,load-is24-retry1,focus-up5is,focus-up5ow,renewcheck-5,renewcheck-6}.log "$W/verified/logs/"
cp -p logs/{isolation.tsv,server.sha256,source.sha256,ipk.tsv} "$W/verified/"
cp -p logs/{ack,checks,native,supervision,checklan,peer,identity,edge,pid-fallback,pid-native,pid-sanitize,pid-stress,policy-checks,uc-src,scan-src,ui_test,setup_ui_test,i18n_test,tools,docs,channel,isolated-signal,qa,meter}.log "$W/verified/checks/"
cp -p comparison/{meter2.c,runner.py} vm/matched/client/measure.py diagnostics/loopback-observed.py scratch/isolated-signal.py report6.py assess.py "$W/verified/measurement/"
cp -p vm/logs/vm.jsonl "$W/verified/logs/lab.jsonl"
cp -p ui/vm/logs/vm.jsonl "$W/verified/logs/ui.jsonl"
tar cf "$W/deliver6.tar" -C "$W" verified -C "$R"/report ui -C "$R" runs.tar.xz archive.sha256 data-files.sha256
(cd "$W";sha256sum deliver6.tar)
date
