#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
ev=/mnt/pg-evidence
media=/mnt/pg-media
run=/var/run/proxy-guard
test -e /.pg-arm-lab && test -e /.proxy-guard-test-root && test -e /etc/pgvm-fixture
test -e "$ev/opened"
test ! -e /sys/class/net/eth0
test ! -e /usr/libexec/proxy-guard-passwall
mode=$(cat "$media/mode")
caseid=$(cat "$media/case")
note(){
 read -r up rest </proc/uptime
 echo "ARM_CASE $up $(date +%s) $*" | tee -a "$ev/progress.log" >/dev/ttyAMA0
}
snapshot(){
 note "SNAP $1"
 sh "$media/snap" "$1"
 note "DONE $1"
 tail -1 "$ev/changes.log" >/dev/ttyAMA0 || :
}
trap 'rc=$?; if [ "$rc" != 0 ];then note "ERROR $rc"; touch "$ev/stopped"; cp /tmp/log/passwall.log "$ev/passwall-last.log" 2>/dev/null || :; logread | tail -100 >"$ev/syslog-tail.log" || :; sync; fi' EXIT
wait_flag(){
 left=$2
 while [ ! -f "$ev/$1" ] && [ "$left" -gt 0 ];do
  sleep 2
  left=$((left-1))
  if [ $((left%30)) -eq 0 ];then
   kill -0 "$watch" "$obs" "$client"
   tail -1 "$ev/changes.log" >/dev/ttyAMA0 || :
   tail -1 "$ev/passwall-events.log" >/dev/ttyAMA0 || :
  fi
 done
 if [ ! -f "$ev/$1" ];then
  note "WAIT_FAILED $1"
  snapshot timeout
  return 8
 fi
 note "OBSERVED $1"
}
note "BOOT $caseid"
case "$mode" in delay|debug|restartdelay) touch /tmp/pg-delay ;; esac
"$media/observer" "$(cat "$media/period")" > /dev/null 2>"$ev/observer.log" </dev/null &
obs=$!
python3 -B "$media/sample.py" </dev/null >"$ev/watch.log" 2>&1 &
watch=$!
cp /tmp/pg-early-* "$ev/" || :
cp "$run/service-start-uptime" "$ev/start-uptime" 2>/dev/null || :
cat /etc/openwrt_release >"$ev/identity"
uname -a >>"$ev/identity"
ls /sys/class/net >>"$ev/identity"
opkg list-installed | grep -E '^(luci-app-passwall|luci-app-proxy-guard|xray-core|nftables-json|firewall4|curl|kmod-nft-tproxy) - ' >"$ev/packages"
sha256sum -c "$media/installed.sha256" >"$ev/checked"
sha256sum /usr/share/passwall/rules/chnroute /usr/share/passwall/rules/chnroute6 >"$ev/rules.sha256"
wc -l /usr/share/passwall/rules/chnroute /usr/share/passwall/rules/chnroute6 >"$ev/rules.count"
uci show proxy_guard >"$ev/config"
cmp -s /etc/config/proxy_guard /etc/proxy-guard/setup/confirmed && echo confirmed >"$ev/verified" || echo unconfirmed >"$ev/verified"
note SETUP_PEER
PG_TEST_FIXTURE_HTTPS_KEY=ecdsa-p256 python3 -B "$media/fixture.py" setup
sh "$media/boundary"
ip netns list >"$ev/ns"
ip -br addr >"$ev/addresses"
ip netns exec pglan python3 -B "$media/client.py" "$mode" </dev/null >"$ev/traffic.jsonl" 2>"$ev/client.err" &
client=$!
note TRAFFIC_STARTED
sleep 8
kill -0 "$watch" "$obs" "$client"
snapshot initial
case "$mode" in
 delay|debug|restartdelay)
  wait_flag fail.4 360
  sleep 3
  snapshot delayed
  note RESTORE_WEB
  rm -f /tmp/pg-delay
  note WEB_RESTORED
 ;;
esac
wait_flag healthy 330
sleep 24
snapshot baseline
case "$mode" in
 restart|restartdelay)
  note EXTRAS_BEGIN
  note PW_STOP
  /etc/init.d/passwall stop >"$ev/pw-stop.log" 2>&1
  note PW_STOP_RETURN
  note GUARD_RESTART
  /etc/init.d/proxy-guard restart >"$ev/guard-restart.log" 2>&1
  note GUARD_RESTART_RETURN
  sleep 32
  snapshot restarted-down
  rm -f "$ev/healthy"
  note PW_START
  /etc/init.d/passwall start >"$ev/pw-start.log" 2>&1
  note PW_START_RETURN
  wait_flag healthy 280
  sleep 25
  snapshot after-restart
 ;;
 flap)
  note EXTRAS_BEGIN
  note SENSITIVE_FAIL
  touch /tmp/pg-delay
  sleep 45
  snapshot sensitive-failure
  rm -f "$ev/healthy"
  note SENSITIVE_RESTORE
  rm -f /tmp/pg-delay
  wait_flag healthy 150
  sleep 75
  snapshot after-sensitive
  note NORMAL_FAIL
  touch /tmp/pg-delay
  sleep 46
  snapshot normal-failure
  rm -f "$ev/healthy"
  note NORMAL_RESTORE
  rm -f /tmp/pg-delay
  wait_flag healthy 150
  sleep 18
 ;;
 reload)
  note EXTRAS_BEGIN
  note FW_RELOAD
  /etc/init.d/firewall reload >"$ev/fw.log" 2>&1
  note FW_RELOAD_RETURN
  rm -f "$ev/healthy"
  sleep 13
  snapshot after-fw
  wait_flag healthy 300
  sleep 14
 ;;
 node)
  note EXTRAS_BEGIN
  python3 -B - <<'PY'
from pathlib import Path as P
import json
p=P('/tmp/pg-offline-fixture')
d=json.loads((p/'backend.json').read_text())
d['log']['access']=str(p/'node-b.access')
d['inbounds'][0]['port']=18081
(p/'node-b.json').write_text(json.dumps(d))
PY
  ip netns exec pgwan /usr/bin/xray run -config /tmp/pg-offline-fixture/node-b.json </dev/null >"$ev/node-b.log" 2>&1 &
  node=$!
  sleep 3
  kill -0 "$node"
  for n in B A;do
   note "SWITCH_$n"
   uci set "passwall.@global[0].$(cat "$media/node_field")=lab$n"
   uci commit passwall
   /etc/init.d/passwall restart >"$ev/pw-$n.log" 2>&1
   note "SWITCH_RETURN_$n"
   rm -f "$ev/healthy"
   wait_flag healthy 270
   sleep 26
   snapshot "switch-$n"
  done
 ;;
esac
sleep 55
snapshot late
note COMPLETE
touch "$ev/stopped"
wait "$watch"
wait "$client"
wait "$obs"
logread | grep -i 'proxy-guard\|passwall\|flow offload' >"$ev/services.log" || :
cp /tmp/log/passwall.log "$ev/passwall-last.log" 2>/dev/null || :
uci show proxy_guard >"$ev/config-final"
sha256sum -c "$media/installed.sha256" >"$ev/checked-final"
note SAVED
sync
