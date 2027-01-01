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
python3 -B - <<'PYDRV'
import time,subprocess
p=subprocess.Popen(['lua','check.lua'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
start=time.monotonic()
with open('probe.tsv','w',buffering=1)as log:
 for n in range(1100):
  p.stdin.write('next\n');p.stdin.flush()
  row=p.stdout.readline();assert row and int(row.split()[0])==n+1
  log.write(row)
  time.sleep(.08)
assert p.wait(timeout=6)==0
elapsed=time.monotonic()-start
assert elapsed>87.9
print('driver elapsed',elapsed)
PYDRV
sleep 1
touch probe.done
wait "$a"; wait "$b"
wc -l *.tsv
awk '$4!="passed"{print}' probe.tsv|head
