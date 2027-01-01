#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -d /mnt/out && test -r /mnt/qa/ui/check.cjs || exit 14
dev=""
for d in /sys/class/net/*; do
 case "$(cat "$d/address")" in
  02:00:5e:02:00:65) dev=$(basename "$d");;
  00:00:00:00:00:00) test "$d" = /sys/class/net/lo;;
  *) exit 87;;
 esac
done
test -n "$dev"
ip addr flush dev "$dev"
ip link set dev "$dev" up
ip addr add 10.77.0.99/24 dev "$dev"
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
mkdir -p /mnt/pg-browser /mnt/runtime
mount -o ro /dev/vdb /mnt/pg-browser
mount -o ro /dev/vdc /mnt/runtime
export LD_LIBRARY_PATH=/mnt/runtime/usr/lib/x86_64-linux-gnu:/mnt/runtime/lib/x86_64-linux-gnu
export FONTCONFIG_FILE=/tmp/fontconfig-qa.xml
echo '<fontconfig><dir>/mnt/runtime/usr/share/fonts</dir><cachedir>/tmp/qa-cache</cachedir></fontconfig>' > "$FONTCONFIG_FILE"
cd /mnt/out
node=/mnt/pg-browser/node/bin/node
case "$2" in
 is24) "$node" /mnt/qa/ui/scope.cjs ui-mobile zh-CN ;;
 ow24|im24) "$node" /mnt/qa/ui/logedge.cjs ui-grid ;;
esac
"$node" /mnt/qa/ui/zoom.cjs ui-grid
exec "$node" /mnt/qa/ui/check.cjs ui-grid
