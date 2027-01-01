#!/bin/sh
# Only inside a disposable disconnected OpenWrt test VM/container.
set -eu
test -f /etc/pgvm-fixture && test -f /.proxy-guard-test-root || exit 1
export PG_SOURCE="${PG_SOURCE:-/src}"
for script in core_test.lua passwall_rule_wait_test.lua client_binding_test.lua feature014_test.lua resource_metrics_test.lua native016_test.lua heartbeat_api_test.lua public_heartbeat_test.lua net_targets_test.lua nft_inventory_fallback_test.lua status_permit_reason_test.lua passwall_runtime_binding_test.lua passwall_reconcile_test.lua migration_test.lua; do
    lua "$PG_SOURCE/tests/vm/$script"
done
# Native and script log readers share the same private directory.
test -f /.proxy-guard-test-root
test "$(uci get proxy_guard.main.enabled)" = 0
active=0
/etc/init.d/proxy-guard running && active=1
tmp="$(mktemp -d /tmp/pg-journal.XXXXXXXX)"
touch "$tmp/test-only-journal"
/etc/init.d/proxy-guard stop
sh "$PG_SOURCE/tests/vm/native_permit.sh"
cleanup() {
    umount /var/run/proxy-guard || return 1
    rm -rf "$tmp"
    [ "$active" = 0 ] || /etc/init.d/proxy-guard start
}
mount -o bind "$tmp" /var/run/proxy-guard || { [ "$active" = 0 ] || /etc/init.d/proxy-guard start; exit 1; }
trap cleanup EXIT
PG_JOURNAL_ISOLATED=1 lua "$PG_SOURCE/tests/vm/heartbeat_log_test.lua"
cleanup
trap - EXIT
stage="$(mktemp -d /tmp/pg-log-languages.XXXXXXXX)"
trap 'rm -rf "$stage"' EXIT
cp "$PG_SOURCE/tests/passwall_log_corpus.json" "$stage/"
cp "$PG_SOURCE/package/root/usr/lib/proxy-guard/fast-state.uc" "$stage/"
cp "$PG_SOURCE/package/root/usr/lib/proxy-guard/passwall-log.uc" "$stage/"
for script in fast_state_test.uc heartbeat_fast_test.uc passwall_log_test.uc passwall_log_languages.uc; do
    cp "$PG_SOURCE/tests/vm/$script" "$stage/"
done
for script in fast_state_test.uc heartbeat_fast_test.uc passwall_log_test.uc passwall_log_languages.uc; do
    ucode "$stage/$script"
done
