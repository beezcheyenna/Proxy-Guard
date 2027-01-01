#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -f /etc/pgvm-fixture
test -e /.proxy-guard-test-root
export PG_SOURCE=/mnt/qa/source
cd "$PG_SOURCE"
sh tests/native_modules.sh
sh tests/setup_boot_test.sh
for f in observation_test log_window_test; do lua "tests/$f.lua"; done
ubus call proxy_guard status >/mnt/out/status-off.json
[ "$(jsonfilter -i /mnt/out/status-off.json -e "@.package_release")" = 7 ]
sh tests/passwall_event_ownership_test.sh
for f in tests/*.uc; do
 case "${f##*/}" in fast_state_test.uc|heartbeat_fast_test.uc|passwall_log_test.uc|passwall_log_languages.uc) continue;; esac
 ucode "$f"
done
sh /mnt/qa/guest/mirror-check.sh
if ! /etc/init.d/proxy-guard running; then /etc/init.d/proxy-guard start; sleep 3;fi
/etc/init.d/proxy-guard running
sh /mnt/qa/guest/handoff.sh
lua /mnt/qa/guest/logbench.lua /mnt/qa/guest/reference > /mnt/out/logbench-6.txt
lua /mnt/qa/guest/logbench.lua /mnt/qa/source > /mnt/out/logbench-7.txt
if grep -q "25.12" /etc/openwrt_release; then sh /mnt/qa/guest/retest7.sh >/mnt/out/retest7.log 2>&1; fi
echo UNITS-COMPLETE
