[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
opkg list-installed >/mnt/out/before
nft list ruleset >/mnt/out/nft0
clean(){
 test ! -e /etc/config/proxy_guard && test ! -e /usr/share/proxy-guard && test ! -e /etc/init.d/proxy-guard || exit 73
 if opkg list-installed |grep -Ei 'proxy[-_]guard';then exit 74;fi
 if nft list ruleset |grep -Ei 'proxy[-_]guard';then exit 75;fi
}
clean
sh /mnt/deps/install.sh client
sh /mnt/qa/deps.sh pwxr fixture
(cd /mnt/service && sha256sum -c media.check >/mnt/out/hash)
cp /mnt/service/bin/xray-linux-amd64 /usr/bin/xray
chmod 755 /usr/bin/xray
opkg list-installed >/mnt/out/after
grep '^luci-app-passwall - 27.1.1-r1' /mnt/out/after
clean
python3 -Bu /mnt/qa/guest/check.py ow24 pwxr "$(cat /mnt/qa/group)"
clean
