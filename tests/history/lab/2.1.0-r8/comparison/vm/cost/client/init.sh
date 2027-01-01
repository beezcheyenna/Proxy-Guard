#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -e /etc/pgvm-fixture && test -e /.proxy-guard-test-root || exit 77
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test ! -e /etc/config/proxy_guard
cd /mnt/qa
v=$(cat /mnt/qa/version);case "$v" in 1|2|3|4|5|6|7|8) version=2.1.0;; 23) version=2.0.2;; *) exit 41;; esac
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
 (cd /mnt/service && sha256sum -c media.check >/mnt/out/service.hash)
 if ! grep -qw stockcore /mnt/qa/opts; then
  case "$1" in
    pwxr|p2x) cp /mnt/service/bin/xray-linux-amd64 /usr/bin/xray; chmod 755 /usr/bin/xray ;;
    nkr|ocr) cp /mnt/service/mihomo /usr/libexec/mihomo;chmod 755 /usr/libexec/mihomo
      if [ "$1" = ocr ];then cp /mnt/service/mihomo /etc/openclash/core/clash_meta;chmod 755 /etc/openclash/core/clash_meta;fi ;;
  esac
 fi
 (uname -a; cat /etc/openwrt_release; openssl version; xray version; if command -v sing-box;then sing-box version;fi; if test -x /usr/libexec/mihomo; then /usr/libexec/mihomo -v;fi; /mnt/service/python -c 'import ssl;print("peer",ssl.OPENSSL_VERSION)';sha256sum /usr/bin/xray /usr/bin/sing-box /usr/libexec/mihomo /etc/openclash/core/clash_meta 2>/dev/null || :) >/mnt/out/versions
fi
cd /mnt/qa
if [ "$mgr" = apk ];then
 cp proxy-guard-local.pem /etc/apk/keys/
 chmod 644 /etc/apk/keys/proxy-guard-local.pem
 apk --no-network --repositories-file /dev/null add /mnt/qa/luci-app-proxy-guard-$version-r"${v}"_x86_64.apk
else
 opkg install /mnt/qa/luci-app-proxy-guard_*.ipk
fi
inventory > /mnt/out/packages-after
grep -E "^luci-app-proxy-guard( - |-)($version-r?$v)([[:space:]]|$)" /mnt/out/packages-after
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
