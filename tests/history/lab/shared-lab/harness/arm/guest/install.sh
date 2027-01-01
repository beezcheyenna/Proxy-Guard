#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -f /.pg-arm-lab
test ! -e /sys/class/net/eth0
test "$(uname -m)" = aarch64
test "$(uname -r)" = 6.6.119
media=/mnt/pg-media
cd "$media"
stamp() { read -r seconds rest </proc/uptime; echo "ARM_LAB $seconds $*"; }
stamp BEGIN
uname -a
cat /etc/openwrt_release
cat /proc/cmdline
ls -1 /sys/class/net
grep -q ' /mnt/pg-media ext4 ro,' /proc/mounts
sha256sum -c SHA256SUMS > /tmp/pg-digests.log || { cat /tmp/pg-digests.log; exit 7; }
stamp "MEDIA_VERIFIED $(wc -l </tmp/pg-digests.log)"
cd /
stamp DNSMASQ_FULL
if opkg list-installed | grep -q '^dnsmasq - '; then
 cp /etc/config/dhcp /tmp/initial-dhcp
 opkg remove dnsmasq
fi
stamp DEPS
opkg install "$media"/deps/*.ipk >/tmp/pg-deps.log 2>&1 || { cat /tmp/pg-deps.log; exit 11; }
tail -6 /tmp/pg-deps.log
stamp CLIENT
opkg install "$media"/tools/luci-app-passwall_*.ipk
stamp GUARD
opkg install "$media"/tools/luci-app-proxy-guard_*.ipk
stamp VERIFY
opkg list-installed >/tmp/pg-list-installed
while IFS= read -r pkg; do
 grep -Fqx "$pkg" /tmp/pg-list-installed || { echo "PACKAGE MISSING $pkg"; exit 13; }
done <"$media/expected"
stamp "INSTALLED $(wc -l <"$media"/expected)"
grep -E '^(luci-app-passwall|luci-app-proxy-guard|kernel|luci-base|rpcd|ucode|lua|curl|firewall4|kmod-veth|kmod-dummy|kmod-nft-socket|kmod-nft-tproxy|ip-full|dnsmasq-full|python3|openssl-util|xray-core|nftables-json) - ' /tmp/pg-list-installed
sha256sum -c "$media"/installed.sha256 >/tmp/pg-files.log 2>&1 || { grep -v ': OK' /tmp/pg-files.log; exit 14; }
stamp "FILES_VERIFIED $(wc -l </tmp/pg-files.log)"
sha256sum /etc/init.d/passwall /usr/share/passwall/app.sh /usr/lib/proxy-guard/worker.lua /usr/lib/proxy-guard/fast-state.uc
test ! -e /usr/libexec/proxy-guard-passwall
test -x /etc/init.d/passwall && test -x /etc/init.d/proxy-guard
test "$(uci -q get proxy_guard.main.enabled)" = 0
test "$(uci -q get passwall.@global[0].enabled)" = 0
stamp DEFAULTS_DISABLED
ubus list proxy_guard | grep -Fx proxy_guard
/usr/bin/xray version | head -1
nft --version
ip -Version
python3 -B -c 'import socket,sqlite3,ssl,ctypes,http.server,urllib.request,ipaddress;print("ARM_LAB PYTHON_OK")'
test -e /proc/self/ns/net
stamp BEGIN_ISOLATION
ip netns add pgcheck
ip link add pgx0 type veth peer name pgx1
ip link set pgx1 netns pgcheck
ip -n pgcheck -brief link show
ip link del pgx0
ip netns del pgcheck
test ! -e /sys/class/net/pgx0
test -z "$(ip netns list)"
test -e /sys/module/nft_tproxy
test -e /sys/module/nft_socket
test -e /sys/module/veth
stamp END_ISOLATION
# Neither client settings nor guard protection are enabled here.
stamp COMPLETE
