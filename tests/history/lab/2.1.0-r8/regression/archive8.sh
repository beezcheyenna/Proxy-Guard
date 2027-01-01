[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
grep -qx 'VALIDATED R8' logs/validate8.log
(cd src;sha256sum --quiet -c ../logs/source.sha256)
(cd ipk;sha256sum -c SHA256SUMS)
cmp candidate/*.ipk ipk/*.ipk
test ! -e "$W/deliver8.tar"
test -z "$(find "$W"/machine vm/staging ui/vm/staging -mindepth 1 -type d -print -quit)"
test -z "$(find "$W"/{raw,net,qbench,continuous} -type l -print -quit)"
python3 -B inventory8.py
d="$W/verified"
mkdir -p "$d"/{checks,logs,measurement,net,query,continuous}
cp -p report/{*.tsv,*.json} "$d/"
cp -p net/report/* "$d/net/"
cp -p qbench/*.tsv "$d/query/"
cp -p continuous/*.tsv "$d/continuous/"
cp -p logs/{isolation.tsv,server.sha256,source.sha256,ipk.tsv} "$d/"
cp -p logs/{ack,checks,native,supervision,checklan,peer,identity,edge,pid-fallback,pid-native,pid-sanitize,pid-stress,policy-checks,uc-src,scan-src,ui_test,setup_ui_test,i18n_test,tools,docs,channel,isolated-signal,qa,check-queries,scan-r8}.log "$d/checks/"
cp -p scan/src/checks.tsv "$d/checks/"
cp -p "$W"/first-check/source.sha256 "$d/checks/initial-build.sha256"
cp -p "$W"/first-check/server.sha256 "$d/checks/initial-server.sha256"
cp -p vm/logs/vm.jsonl "$d/logs/"
cp -p ui/vm/logs/vm.jsonl "$d/logs/vm-ui.jsonl"
cp -p logs/{verify-and-pack,final-ipk,final-overview,assess,report8,screens,contents,compare-ipk,matched,matched2,jobs,extras,diagstate,udp-diag,echchecks,focus-up7is,focus-up7ow,renewcheck-7,renewcheck-8,cpu7,offset-7,offset-8,manager,extended-cpu,launch8,validate8,network-verified,qbench-verified,continuous-verified,follow-analysis,build}.log "$d/logs/"
find logs -maxdepth 1 -type f \( -name '*.rc' -o -name 'cmp-*.log' -o -name '*retry*.log' -o -name '*retest*.log' -o -name 'cpu-extra-*.log' -o -name 'qb-*.log' \) -exec cp -p {} "$d/logs/" \;
cp -a net/logs "$d/net/"
cp --parents -p comparison/{meter2.c,runner.py} diagnostics/loopback-observed.py scratch/{isolated-signal.py,check-queries.*,channel-test.*} report6.py assess.py focus7.py cpu7/verify.py follow/verify.py continuous/check.py net/{validate.py,run,launch,first-retry,qwire,qoffset,more-renew} qbench/{*.c,compile.sh,build-wire,build-offset,check.py,launch} vm/{matched,fwagain,loadagain,extra_cpu,qwire,qoffset,offsetlong,continuous,cross,renewals,defaults}/client/measure.py vm/verify8/query.py net/initial/*/measure.py inventory8.py validate8.sh verifyui.py collect-ui.py archive8.sh "$d/measurement/"
mkdir -p "$d/measurement/guest"
cp -p "$N/src/"{cross.c,renewals.c,longwatch.c} "$d/measurement/guest/"
cp -p candidate/{files.json,result.json} "$d/checks/"
(cd "$W";find raw net qbench continuous -type f -print0|LC_ALL=C sort -z|xargs -0 sha256sum >data-files.sha256;tar cf - raw net qbench continuous|xz -T3 -2 >runs.tar.xz;sha256sum runs.tar.xz data-files.sha256 >archive.sha256;sha256sum -c archive.sha256)
mkdir -p "$W/check-archive"
tar -xf "$W/runs.tar.xz" -C "$W/check-archive"
(cd "$W/check-archive";sha256sum -c --quiet ../data-files.sha256;find raw net qbench continuous -type f -print0|LC_ALL=C sort -z|xargs -0 sha256sum)>"$W/restored.sha256"
cmp "$W/data-files.sha256" "$W/restored.sha256"
cp -p "$W"/{runs.tar.xz,data-files.sha256,archive.sha256} .
echo "original files";wc -l data-files.sha256
(cd "$W";tar cf deliver8.tar verified runs.tar.xz data-files.sha256 archive.sha256 -C "$R/report" ui;sha256sum deliver8.tar)
date -u
