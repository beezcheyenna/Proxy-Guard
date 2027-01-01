#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -f /.proxy-guard-test-root
test -f /etc/pgvm-fixture
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test "$(cat /sys/class/net/eth0/address)" = 02:00:5e:01:01:01
for app in ubus nft lua ucode python3 openssl curl ip uci; do command -v "$app" >/dev/null || { echo "MISSING $app";exit 2; }; done
python3 -B /mnt/pg-test/check.py
nft -j list tables >/dev/null
test "$(uci -q get proxy_guard.main.enabled)" = 0
python3 -B - <<'OFF'
import subprocess as sp,json
tables=json.loads(sp.check_output(['nft','-j','list','tables']))['nftables']
assert not [x for x in tables if x.get('table',{}).get('name')=='proxy_guard'],tables
if sp.run(['/etc/init.d/proxy-guard','running'],capture_output=True).returncode==0:
 status=json.loads(sp.check_output(['ubus','-t','10','call','proxy_guard','status']))
 print('procd active, enforcement:',status.get('enforcement'),'last probe:',status.get('last_probe_at'))
 assert status.get('enforcement')=='off' and not status.get('last_probe_at'),str(status)[:350]
OFF
ip netns add pgsetup
trap 'ip link del pgsetup0 2>/dev/null || :; ip netns del pgsetup 2>/dev/null || :' EXIT
ip link add pgsetup0 type veth peer name pgsetup1
ip link set pgsetup1 netns pgsetup
ip netns exec pgsetup ip link show pgsetup1 >/dev/null
ip link del pgsetup0
ip netns del pgsetup
trap - EXIT
echo 'LAB-OK isolated, veth+netns, runtime integrity, disabled by default'
