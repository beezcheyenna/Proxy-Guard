[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -e /.proxy-guard-test-root
cd /mnt/out
mkdir timeline; cd timeline
last=none
while ! test -f /tmp/end-sampling; do
  now=$(cut -d' ' -f1 /proc/uptime)
  tok=$(sha256sum /etc/config/proxy_guard |cut -d' ' -f1)
  if test "$tok" != "$last"; then
    uci export proxy_guard > "$now.uci"
    ubus -t 5 call proxy_guard status > "$now.json" || true
    last=$tok
  fi
  echo "$now $(date +%s) $tok" >> revisions
  sleep 1
done
