[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
E=/mnt/pg-evidence
test -s "$E/injected.txt"
cat "$E/injected.txt" "$E/upgrade.stderr"
status=$(cat "$E/upgrade.rc")
opkg status luci-app-proxy-guard > "$E/pkg.status" || :
grep -E '^(Status|Version):' "$E/pkg.status" || :
sha256sum /etc/config/proxy_guard /etc/config/network /etc/config/dhcp /etc/config/firewall > "$E/after.hashes"
cmp "$E/after.hashes" "$E/before.hashes"
test ! -e /var/run/proxy-guard/removing
test -z "$(find /var/run/proxy-guard -name 'stop.*')"
ubus -S call service list '{"name":"proxy-guard-setup"}' >"$E/after.setup"
ubus -S call proxy_guard status >"$E/after.rpc"
test "$(wc -l < "$E/injected.txt")" -eq 1
case "$1" in
 errorstop) test "$status" != 0;grep -F 'Version: 2.0.2-6' "$E/pkg.status";;
 *) test "$status" = 0;grep -F 'Version: 2.0.2-7' "$E/pkg.status";;
esac
if [ "$1" != errorbus ];then
 grep -F 'Command failed: ubus call service delete { "name": "proxy-guard" } (Not found)' "$E/upgrade.stderr"
fi
case "$1" in
 errormixed) grep -F missing-test-input "$E/upgrade.stderr";;
 errorquery|errorbus) grep -iE 'failed to connect|connection failed|unable to connect|connect to ubus|connection refused' "$E/upgrade.stderr";;
esac
echo "PASS $1 errors visible, original status behavior and config retained"

