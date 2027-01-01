#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -f /etc/pgvm-fixture && test -f /.proxy-guard-test-root
test "$(uci get proxy_guard.main.enabled)" = 1
test "$(uci get proxy_guard.main.check_mode)" = web
test "$(uci get proxy_guard.main.proxy_client)" = passwall
cd /mnt/scale
sha256sum -c SHA256SUMS
dir=/usr/share/pg-lab-boot
grep -q 'tcp dport 443 drop' "$dir/early.py"
sed -i 's/tcp dport 443 drop/tcp dport 443 counter/' "$dir/early.py"
cp observe.py "$dir/scale.py"
cat >/etc/rc.d/S17zzscale <<'RC'
#!/bin/sh
( /usr/bin/python3 -B /usr/share/pg-lab-boot/scale.py </dev/null >/tmp/pg-scale.log 2>&1 & )
RC
chmod 755 /etc/rc.d/S17zzscale
for n in chnroute chnroute6; do
 dst=/usr/share/passwall/rules/$n
 case "$1" in
  full) cp "$n" "$dst";;
  tiny) head -n 1 "$n" > "$dst";;
  *) exit 12;;
 esac
 wc -l "$dst"
 sha256sum "$dst"
done
uci get passwall.@global[0].chn_list
sha256sum /etc/config/passwall /etc/config/proxy_guard
sync
