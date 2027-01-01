[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
grep -qx 'CHECKS AND PACKAGING COMPLETE' logs/verify-and-pack.log
w=$(cat logs/work)
proof="$w/verified"
mkdir -p "$proof"/{tests,baseline,checks,traces}
cp report/*.tsv report/{packages,verification}.json "$proof/"
cp logs/{isolation.tsv,recheck-lock.log,ipk.tsv,jobs.log,screens.log,final-ipk.log,verify-and-pack.log,source.sha256,server.sha256} "$proof/"
for n in ack checks native supervision checklan peer identity edge pid-fallback pid-native pid-sanitize pid-stress policy-checks uc-src scan-src ui_test setup_ui_test i18n_test tools docs contents;do cp logs/$n.log "$proof/checks/";done
for f in logs/*-retry*.log;do if test -s "$f";then echo "Retained retry evidence on build host: $f";fi;done
cp "$R2"/report/stalled-task.tsv "$proof/baseline/r1-r2-stalled-task.tsv"
cp "$R2"/report/boot-recovery.tsv "$proof/baseline/r1-r2-boot.tsv"
cp "$R2"/report/exit-stats.tsv "$proof/baseline/r2-intermediate-stats.tsv"
cp "$R1"/report/exit-stats.tsv "$proof/baseline/r1-original-stats.tsv"
cp "$R2"/logs/jobs.log "$proof/baseline/r2-intermediate-jobs.log"
cp scratch/{checklan.lua,idcheck.py} "$proof/tests/"
cp {scheduled,boundary,rerun-locked,suite,regression_jobs,verify-cases,verifyui,recovery,latency,details,check-first,collect27,thread-check,isolation}.py {verify-package,build,warmcompile,peer}.sh "$proof/tests/"
cp ui/scripts/{check,live,touch}.cjs "$proof/tests/"
cp candidate/{files,result}.json "$proof/"
python3 -B - "$proof" <<'PY'
import json,shutil,csv,sys,hashlib
from pathlib import Path as P
proof=P(sys.argv[1])
for r in csv.DictReader(open('report/exit-timings.tsv'),delimiter='\t'):
 p=P(r['file']);dest=proof/'traces'/(r['version']+'-'+r['id'])
 dest.mkdir(exist_ok=True)
 shutil.copy2(p,dest/p.name)
 trace=p.with_name(r['trial']+'-timeline.tsv')
 if trace.exists() and float(r['stop_ms'])>=30:shutil.copy2(trace,dest/trace.name)
for q in P('h2time/runs').glob('*/*/evidence/h2.log'):
 vals=[l.split()for l in q.read_text().splitlines()if l.startswith('TIMED ')]
 if vals:
  with open(proof/('timing-'+q.parents[2].name[-8:]+'.tsv'),'w')as f:
   f.write('test\telapsed_s\tstatus\n')
   for line in vals:f.write('\t'.join([line[1],line[2],line[-1]])+'\n')
assert len(list((proof/'traces').glob('*/*-measure.json')))==350
PY
(cd "$proof"; find . -type f ! -name SHA256SUMS -print0|LC_ALL=C sort -z|xargs -0 sha256sum >SHA256SUMS;sha256sum --quiet -c SHA256SUMS; wc -l SHA256SUMS;du -sh .)
