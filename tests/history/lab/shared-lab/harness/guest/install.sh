#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -f /.proxy-guard-test-root
test -f /etc/pgvm-fixture
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test "$(cat /sys/class/net/eth0/address)" = 02:00:5e:01:01:01
cd /mnt/pg-test
sha256sum -c local.sha256
if command -v apk >/dev/null; then
 cp proxy-guard-local.pem /etc/apk/keys/proxy-guard-local.pem
 chmod 644 /etc/apk/keys/proxy-guard-local.pem
 apk --no-network --repositories-file /dev/null add /mnt/pg-test/luci-app-proxy-guard-1.0.2-r1.apk
else
 opkg install /mnt/pg-test/luci-app-proxy-guard_1.0.2-1_all.ipk
fi
sh /mnt/pg-test/verify.sh
