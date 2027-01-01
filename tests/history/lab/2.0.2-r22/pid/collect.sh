[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
umask 077
mkdir -p report/{checks/{router,ui},output/playwright,scripts/{panel,net}}
mkdir -p report/scripts/net/life/client
cp -a vm/life/*.py report/scripts/net/life/
cp -a vm/life/client/*.{sh,py} report/scripts/net/life/client/
cp -a ui/vm/life ui/scripts ui/run report/scripts/panel/
cp -a scripts/*.py *.sh report/scripts/
cp -a vm/logs/vm.jsonl report/checks/router/guests.jsonl
cp -a ui/vm/logs/vm.jsonl report/checks/ui/guests.jsonl
mkdir -p report/checks/logs;cp -a logs/*.{log,tsv,sha256} report/checks/logs/
for c in vm/runs/*;do
 test -f "$c/case.json" || continue
 caseid=$(basename "$c")
 fw=$(echo "$caseid"|cut -d- -f3)
 dest=report/checks/router/"$caseid"
 mkdir -p "$dest"
 cp -a "$c"/case.json "$dest"/
 if test -e "$c"/runner-error.txt;then cp -a "$c"/runner-error.txt "$dest"/;fi
 if test -e "$c/$fw/clean.txt";then cp -a "$c/$fw/clean.txt" "$dest"/;fi
 for f in "$c/$fw/evidence/"{install.json,install.log,regression.log,generation.log,udp-order.log,protocol.log,permit.log,status.log,cache.log,h2.log,loopback.log,ech.log,authenticated.log,tls.log,finish.log,tls-results.jsonl,tls-guest-context.json,module.log};do
   if test -f "$f";then cp -a "$f" "$dest/";fi
 done
done
for c in ui/vm/runs/*;do
 test -f "$c/case.json" || continue
 caseid=$(basename "$c")
 fw=$(echo "$caseid"|cut -d- -f3)
 dest=report/checks/ui/"$caseid"
 mkdir -p "$dest"
 cp -a "$c/case.json" "$dest/"
 for f in "$c/$fw"/*.txt "$c"/runner-error.txt "$c/browser/"*-tail.txt;do
  if test -f "$f";then cp -a "$f" "$dest"/;fi
 done
 for job in baseline candidate live touch;do
   evid="$c/browser/evidence/$job"
   test -e "$evid/ui.jsonl" || continue
   out=report/output/playwright/"$job/$fw"
   mkdir -p "$out"
   cp -a "$evid/ui.jsonl" "$evid/browser.log" "$out/"
   if test "$job" = touch;then
     for pic in "$evid"/"$fw"-{monitor-overview,restored-overview,restored-again,rollback}-*.png;do
       if test -f "$pic";then cp -a "$pic" "$out/";fi
     done
   else
     cp -a "$evid/"*.png "$out/"
   fi
 done
done
for f in candidate/result.json candidate/files.json candidate/SHA256SUMS;do cp "$f" report/checks/;done
du -sh report;find report/output -name '*.png'|wc -l
python3 -B scratch/clients.py
cp -a logs/libs.{initial,final} report/checks/logs/
cp -a vm/fwtest/route.py report/scripts/clients/route-reload.py
cp -a scratch/clients.py qa-package.py report/scripts/
cp -a src/tests/udp_retry_order.py report/scripts/net/life/
