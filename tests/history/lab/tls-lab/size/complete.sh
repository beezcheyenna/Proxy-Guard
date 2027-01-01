[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -e
for i in $(seq 1 90);do
 if grep -q 'ALL PASS armsr full' armsr-full-missing.log 2>/dev/null && grep -q 'ALL PASS armsr compact' armsr-compact-24.log 2>/dev/null;then
 bash -x results.sh >check.log 2>&1 || { tail -20 check.log;exit 1; }
 python3 report.py >REPORT.zh-CN.md
 sha256sum REPORT.zh-CN.md >>evidence.sha256
 sha256sum -c --quiet evidence.sha256
 head -44 REPORT.zh-CN.md
 exit 0
 fi
 sleep 3
done
exit 1
