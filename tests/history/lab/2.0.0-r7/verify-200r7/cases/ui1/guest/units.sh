#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -f /etc/pgvm-fixture
test -e /.proxy-guard-test-root
export PG_SOURCE=/mnt/qa/source
cd "$PG_SOURCE"
sh tests/native_modules.sh
sh tests/setup_boot_test.sh
for f in feature014_test client_binding_test passwall_rule_wait_test observation_test log_window_test status_permit_reason_test; do lua "tests/$f.lua"; done
ubus call proxy_guard status >/mnt/out/status-off.json
[ "$(jsonfilter -i /mnt/out/status-off.json -e "@.package_release")" = 7 ]
sh tests/passwall_event_ownership_test.sh
for f in tests/*.uc; do
 case "${f##*/}" in fast_state_test.uc|heartbeat_fast_test.uc|passwall_log_test.uc|passwall_log_languages.uc) continue;; esac
 ucode "$f"
done
sh /mnt/qa/guest/mirror-check.sh
echo UNITS-COMPLETE
