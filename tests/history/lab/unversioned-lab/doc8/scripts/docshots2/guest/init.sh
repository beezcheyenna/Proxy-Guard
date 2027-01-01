#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -e /etc/pgvm-fixture && test -e /.proxy-guard-test-root || exit 77
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test ! -e /etc/config/proxy_guard
cd /mnt/qa
v=$(cat /mnt/qa/version);case "$v" in 2) :;; *) exit 41;; esac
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
 apk --no-network --repositories-file /dev/null add /mnt/qa/luci-app-proxy-guard-2.0.1-r"${v}"_x86_64.apk
else
 opkg install /mnt/qa/luci-app-proxy-guard_*.ipk
fi
inventory > /mnt/out/packages-after
grep -E "^luci-app-proxy-guard( - |-)(2\.0\.1-r?$v)([[:space:]]|$)" /mnt/out/packages-after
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
test "$1" = pwxr
test -e /.proxy-guard-test-root
python3 -B - <<'SET_CREDENTIAL'
import subprocess, pathlib
p=pathlib.Path('/mnt/qa/lab-login').read_bytes()
assert len(p)==48
r=subprocess.run(['passwd','root'],input=p+b'\n'+p+b'\n',stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
assert r.returncode==0
SET_CREDENTIAL
echo prepared
