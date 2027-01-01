[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
export HOME=$PWD/home TMPDIR=$PWD/tmp PG_SOURCE=$PWD/src
log=$PWD/logs
sed -n '/^export PG_LUCI_CBI=/,/^python3 -B src\/tools\/build_ipk.py/p' build.sh |sed '/dest=\|native=\|^test "\$dest"/d;/^python3 .*build_ipk.py/d' >"$log/precheck"
source "$log/precheck"
( cd src
for test in passwall_verdict passwall_redirect passwall_proof passwall_lock passwall2_verdict passwall_reload; do ucode tests/${test}_test.uc;done
sh -n package/root/usr/lib/proxy-guard/passwall-events.sh
sh tests/passwall_event_ownership_test.sh
) >"$log/policy-checks.log" 2>&1
cat "$log/policy-checks.log"|tail -n10
