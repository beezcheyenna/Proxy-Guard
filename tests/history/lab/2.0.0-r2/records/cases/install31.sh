#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
# Disposable x86_64 OpenWrt-family guest only. No network repositories.
set -eu
cd /mnt/pg-clients
test -f /etc/openwrt_release && test "$(uname -m)" = x86_64 && command -v uci >/dev/null || { echo 'Need x86_64 OpenWrt-family VM' >&2; exit 91; }
test -z "$(ip -4 route show default)" && test -z "$(ip -6 route show default)" || { echo 'Refusing non-isolated setup' >&2; exit 92; }
test -f packages.tsv && test -d packages
mode=$1
case "$mode" in
  pwx|pwxr|passwall) app=passwall; names="chinadns-ng dns2socks microsocks tcping xray-core" ;;
  pws|pwsr) app=passwall; names="chinadns-ng dns2socks microsocks tcping sing-box" ;;
  p2x|passwall2) app=passwall2; names="geoview tcping v2ray-geoip v2ray-geosite xray-core" ;;
  p2s) app=passwall2; names="geoview tcping v2ray-geoip v2ray-geosite sing-box" ;;
  nkr|nkt|nikki) app=nikki; names="mihomo-meta nikki" ;;
  ocr|oct|openclash) app=openclash; names="mihomo-meta" ;;
  hpr|hpt|homeproxy) app=homeproxy; names="sing-box" ;;
  *) echo 'Use pwx pwxr pws pwsr p2x p2s nkr nkt ocr oct hpr hpt' >&2; exit 93 ;;
esac
if [ "$#" = 2 ] && [ "$2" = fixture ]; then
  case " $names " in *" xray-core "*) ;; *) names="$names xray-core" ;; esac
elif [ "$#" != 1 ]; then exit 93; fi
test "$app" = passwall
if command -v apk >/dev/null; then fmt=apk; else fmt=ipk; fi
[ "$(cat format)" = "$fmt" ] || { echo 'Wrong package media' >&2; exit 94; }
set --
for name in $names; do
  file=$(awk -F '\t' -v n="$name" '$1==n { print $2 }' packages.tsv)
  hash=$(awk -F '\t' -v n="$name" '$1==n { print $3 }' packages.tsv)
  [ -n "$file" ] && [ -f "packages/$file" ] || { echo "Missing package $name" >&2; exit 95; }
  [ "$(sha256sum "packages/$file" | cut -d ' ' -f1)" = "$hash" ] || { echo "Hash mismatch $name" >&2; exit 96; }
  set -- "$@" "$PWD/packages/$file"
done
if [ "$fmt" = apk ]; then
 set -- "$@" /mnt/mix/luci-app-passwall-26.12.13-r1.apk
else
 set -- "$@" /mnt/mix/luci-app-passwall_26.12.13-r1_all.ipk
fi
echo "Offline installation $mode $names"
if [ "$fmt" = apk ]; then
  apk --no-network --repositories-file /dev/null --allow-untrusted add "$@"
else
  opkg install "$@"
fi
if [ "$app" = openclash ]; then
  test -s /usr/libexec/mihomo
  target=/etc/openclash/core/clash_meta
  if [ ! -e "$target" ] && [ ! -L "$target" ]; then
    mkdir -p /etc/openclash/core
    cp /usr/libexec/mihomo "$target"
    chmod 0755 "$target"
  fi
  cmp -s /usr/libexec/mihomo "$target" || { echo 'Existing OpenClash core differs. Preserved.' >&2; exit 97; }
fi
if [ "$fmt" = apk ]; then
  apk --no-network list --installed | grep -E '^((luci-app-(openclash|passwall|passwall2|homeproxy|nikki))|xray-core|sing-box|mihomo-meta|nikki)-'
else
  opkg list-installed | grep -E '^((luci-app-(openclash|passwall|passwall2|homeproxy|nikki))|xray-core|sing-box|mihomo-meta|nikki) '
fi
