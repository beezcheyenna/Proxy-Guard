#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
cd /mnt/ui-export
exec >browser.log 2>&1
dev=
for f in /sys/class/net/*;do
 case "$(cat "$f/address")" in
  02:00:5e:02:00:65) dev=${f##*/} ;;
  00:00:00:00:00:00) test "${f##*/}" = lo ;;
  *) exit 9 ;;
 esac
done
test -n "$dev"
ip addr flush dev "$dev"
ip link set dev "$dev" up
ip addr add 10.77.0.100/24 dev "$dev"
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
ip -br a
mkdir -p /mnt/pg-browser /mnt/pg-browser-runtime
mount -o ro -L PGBROWSER /mnt/pg-browser
mount -o ro -L PGBROWSERLIBS /mnt/pg-browser-runtime
export LD_LIBRARY_PATH=/mnt/pg-browser-runtime/usr/lib/x86_64-linux-gnu:/mnt/pg-browser-runtime/lib/x86_64-linux-gnu
export FONTCONFIG_FILE=/tmp/pg-browser-fonts.xml
export PLAYWRIGHT_BROWSERS_PATH=/tmp/pg-browser-cache
echo '<?xml version="1.0"?><!DOCTYPE fontconfig SYSTEM "fonts.dtd"><fontconfig><dir>/mnt/pg-browser-runtime/usr/share/fonts</dir><cachedir>/tmp/pg-fontconfig</cachedir></fontconfig>' > "$FONTCONFIG_FILE"
export PATH=/mnt/pg-browser/node/bin:$PATH
node --version
/mnt/pg-browser/chrome-linux64/chrome --version
curl -q -Is --max-time 8 http://10.77.0.1/cgi-bin/luci/
exec node /mnt/ui-driver/ui.cjs
