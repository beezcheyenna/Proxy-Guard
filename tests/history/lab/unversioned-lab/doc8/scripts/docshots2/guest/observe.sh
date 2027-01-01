#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -e /.proxy-guard-test-root
while ! test -f /tmp/docshots-end; do
 now=$(cut -d' ' -f1 /proc/uptime)
 sha=$(sha256sum /etc/config/proxy_guard | cut -d' ' -f1)
 echo "$now $(date +%s) $sha" >> /mnt/out/docshots.uci-stamps
 ubus -t 5 -S call proxy_guard status | python3 -Bc "import json,sys,time; s=json.load(sys.stdin); print(json.dumps(dict({k:s.get(k) for k in ('enabled','version','package_release','phase','enforcement','mode','check_mode','stale','last_probe_ok','block_reasons')},wall=time.time())))" >> /mnt/out/docshots.state
 sleep 2
done
