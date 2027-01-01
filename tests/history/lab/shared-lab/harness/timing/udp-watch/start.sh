[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
cd /mnt/pg-evidence
test -f /etc/pgvm-fixture
test -f /.proxy-guard-test-root
test "$(uci -q get proxy_guard.main.enabled)" = 0
test -z "$(ip route show default | grep -v 'dev pgwan0')" 
test "$(ip netns list | wc -l)" -eq 2
test "$(ip netns exec pgwan ip -4 addr show lo | grep -c '9.9.9.9/32')" -gt 0
i=0
until netstat -lnt | grep -q ':1070 ';do sleep 1;i=$((i+1)); test "$i" -lt 40; done
sha256sum /usr/lib/proxy-guard/udp.lua
sleep 4
ip netns exec pgwan python3 -B watch.py peer &
a=$!
python3 -B watch.py gateway &
b=$!
sleep 2
test -f peer.ready && test -f gateway.ready || exit 4
lua check.lua >probe.tsv
sleep 1
touch probe.done
wait "$a"; wait "$b"
wc -l *.tsv
awk '$4!="passed"{print}' probe.tsv|head
