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
cp -p report/*.tsv report/*.json "$W/verified/"
for n in compile build native checks scan-src supervisor ack-test peer uc-src hostverify isolated-signal review matched matched2 extras cpu7 offset-6 offset-7 echchecks udp-diag diagstate suite panels-when-ready;do test -s logs/$n.rc;done
cp -p logs/{verify-and-pack,final-ipk,final-overview,hostverify,assess,report7,screens,contents,compare-ipk,matched,matched2,jobs,extras,diagstate,udp-diag,echchecks,focus-up6is,focus-up6ow,renewcheck-6,renewcheck-7,cpu7,offset-6,offset-7,manager,extended-cpu,regression}.log "$W/verified/logs/"
find logs -maxdepth 1 -type f \( -name '*.rc' -o -name 'cmp-*.log' -o -name '*retry*.log' -o -name '*retest*.log' -o -name 'cpu-extra-*.log' \) -exec cp -p {} "$W/verified/logs/" \;
cp -p logs/{isolation.tsv,server.sha256,source.sha256,ipk.tsv} "$W/verified/"
cp -p logs/{ack,checks,native,supervision,checklan,peer,identity,edge,pid-fallback,pid-native,pid-sanitize,pid-stress,policy-checks,uc-src,scan-src,ui_test,setup_ui_test,i18n_test,tools,docs,channel,isolated-signal,qa}.log "$W/verified/checks/"
cp -p scan/src/checks.tsv "$W/verified/checks/"
cp -p comparison/{meter2.c,runner.py} vm/matched/client/measure.py diagnostics/loopback-observed.py scratch/isolated-signal.py report6.py assess.py focus7.py cpu7/{prep,verify}.py "$W/verified/measurement/"
cp -p vm/verified88/client/measure.py "$W/verified/measurement/manager-88ms.py"
cp -p vm/extra_cpu/client/measure.py "$W/verified/measurement/extra-cpu.py"
cp -p vm/logs/vm.jsonl "$W/verified/logs/lab.jsonl"
cp -p ui/vm/logs/vm.jsonl "$W/verified/logs/ui.jsonl"
cp -p follow/verify.py "$W/verified/measurement/verify-locked.py"
cp -p vm/fwagain/route.py "$W/verified/measurement/locked-host.py"
cp -p vm/fwagain/client/measure.py "$W/verified/measurement/locked-guest.py"
cp -p logs/follow-*.log "$W/verified/logs/"
tar cf "$W/deliver7.tar" -C "$W" verified -C "$R"/report ui -C "$R" runs.tar.xz archive.sha256 data-files.sha256
(cd "$W";sha256sum deliver7.tar)
date
