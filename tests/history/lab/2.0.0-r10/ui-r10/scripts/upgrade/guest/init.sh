#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -e /etc/pgvm-fixture && test -e /.proxy-guard-test-root || exit 77
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test ! -e /etc/config/proxy_guard
cd /mnt/qa
v=$(cat /mnt/qa/version);case "$v" in 10) :;; *) exit 41;; esac
if command -v apk >/dev/null;then mgr=apk;else mgr=opkg;fi
inventory(){
 if [ "$mgr" = apk ];then apk --no-network list --installed;else opkg list-installed;fi
}
inventory > /mnt/out/packages-before
if grep '^luci-app-proxy-guard' /mnt/out/packages-before;then exit 43;fi
if [ "$1" != none ];then
 sh /mnt/deps/install.sh client
 case "$1" in
  pwsr|p2s|hpr)
   if [ "$mgr" = apk ];then apk --no-network --repositories-file /dev/null --allow-untrusted add /mnt/mods/*.apk;else opkg install /mnt/mods/*.ipk;fi;;
 esac
 sh /mnt/pg-clients/install.sh "$1" fixture
fi
cd /mnt/qa
if [ "$mgr" = apk ];then
 cp proxy-guard-local.pem /etc/apk/keys/
 chmod 644 /etc/apk/keys/proxy-guard-local.pem
 apk --no-network --repositories-file /dev/null add /mnt/qa/prior/*.apk
else
 opkg install /mnt/qa/prior/*.ipk
fi
inventory > /mnt/out/packages-r9
grep -E '^luci-app-proxy-guard( - |-)(2[.]0[.]0-r?9)([[:space:]]|$)' /mnt/out/packages-r9
test "$(uci get proxy_guard.main.enabled)" = 0
test "$(uci get proxy_guard.main.socks_port)" = 1070
( cd /www/luci-static/resources; sha256sum view/proxy-guard/*.js proxy_guard*.js ) >/mnt/out/ui-r9
uci set proxy_guard.main.socks_port=11171
uci commit proxy_guard
uci export proxy_guard > /mnt/out/modified-r9.uci
sha256sum /etc/config/proxy_guard >/mnt/out/before-r10.sha256
cd /mnt/qa
if [ "$mgr" = apk ];then
 cp proxy-guard-local.pem /etc/apk/keys/
 chmod 644 /etc/apk/keys/proxy-guard-local.pem
 apk --no-network --repositories-file /dev/null add /mnt/qa/luci-app-proxy-guard-2.0.0-r"${v}"_x86_64.apk
else
 opkg install /mnt/qa/luci-app-proxy-guard_*.ipk
fi
inventory > /mnt/out/packages-after
grep -E "^luci-app-proxy-guard( - |-)(2\.0\.0-r?$v)([[:space:]]|$)" /mnt/out/packages-after
uci export proxy_guard >/mnt/out/factory.uci
test "$(uci get proxy_guard.main.enabled)" = 0
/etc/init.d/rpcd restart
for i in $(seq 1 25);do
 if ubus -t 3 list proxy_guard|grep -qx proxy_guard;then break;fi
 sleep 1
done
ubus -v list proxy_guard > /mnt/out/rpc.txt
ubus -t 12 call proxy_guard status > /mnt/out/factory.json
python3 -B -c 'import json,ssl,struct,socket,threading,subprocess,sys; print(sys.version)'
df -h /
echo prepared

uci export proxy_guard > /mnt/out/after-r10.uci
sha256sum /etc/config/proxy_guard >/mnt/out/after-r10.sha256
test "$(uci get proxy_guard.main.socks_port)" = 11171
test "$(uci get proxy_guard.main.enabled)" = 0
test "$(uci get proxy_guard.main.check_mode)" = public
test "$(cat /mnt/out/modified-r9.uci)" = "$(cat /mnt/out/after-r10.uci)"
echo 'upgrade retained custom port and entire exported config'
