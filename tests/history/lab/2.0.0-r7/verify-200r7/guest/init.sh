#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -e /etc/pgvm-fixture && test -e /.proxy-guard-test-root || exit 77
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test ! -e /etc/config/proxy_guard
cd /mnt/qa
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
if [ -f older/option ]; then
 if [ "$mgr" = apk ];then
  cp proxy-guard-local.pem /etc/apk/keys/
  chmod 644 /etc/apk/keys/proxy-guard-local.pem
  apk --no-network --repositories-file /dev/null add /mnt/qa/older/*.apk
 else opkg install /mnt/qa/older/*.ipk;fi
 inventory | grep -E '^luci-app-proxy-guard( - |-)(2\.0\.0-r?3)'
 case "$(cat older/option)" in
  schedule) opts="schedule_enabled=1 schedule_start=10:10:10 schedule_end=10:10:10 schedule_repeat=daily";;
  udp) opts="udp_check=1 udp_server=9.9.9.9 udp_port=0";;
  *) exit 2;;
 esac
 for pair in $opts; do uci set proxy_guard.main.$pair; done
 uci commit proxy_guard
 uci export proxy_guard >/mnt/out/r3.uci
fi
if [ "$mgr" = apk ];then
 cp proxy-guard-local.pem /etc/apk/keys/
 chmod 644 /etc/apk/keys/proxy-guard-local.pem
 apk --no-network --repositories-file /dev/null add /mnt/qa/luci-app-proxy-guard-2.0.0-r7_x86_64.apk
else
 opkg install /mnt/qa/luci-app-proxy-guard_*.ipk
fi
inventory > /mnt/out/packages-after
grep -E '^luci-app-proxy-guard( - |-)(2\.0\.0-r?7|1\.0\.2-1)' /mnt/out/packages-after
uci export proxy_guard >/mnt/out/factory.uci
test "$(uci get proxy_guard.main.enabled)" = 0
if [ -f older/option ]; then
 for pair in $opts;do test "$(uci get proxy_guard.main.${pair%%=*})" = "${pair#*=}";done
 echo r3-settings-preserved
fi
/etc/init.d/rpcd restart
ready=0
for i in $(seq 1 25);do
 if ubus -t 3 list proxy_guard|grep -qx proxy_guard && ubus -v list proxy_guard > /mnt/out/rpc.txt && ubus -t 12 call proxy_guard status > /mnt/out/factory.json;then
  ready=$((ready+1))
  if [ "$ready" = 2 ]; then break;fi
 else
  echo "rpcd still starting after restart $i"
  ready=0
 fi
 sleep 1
done
test "$ready" = 2
python3 -B -c 'import json,ssl,struct,socket,threading,subprocess,sys; print(sys.version)'
df -h /
echo prepared
