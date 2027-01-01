[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -f /etc/pgvm-fixture
test -f /.proxy-guard-test-root
test "$(uci get proxy_guard.main.enabled)" = 0
if ! /etc/init.d/proxy-guard running;then /etc/init.d/proxy-guard start;fi
sleep 3
/etc/init.d/proxy-guard running
echo 'Service running before request tests'
sh /mnt/qa/guest/handoff.sh
sleep 2
for ver in 6 7 7 6 7 6 6 7; do
 root=/mnt/qa/source
 if test "$ver" = 6; then root=/mnt/qa/guest/reference;fi
 echo "set $ver"
 lua /mnt/qa/guest/logsmall.lua "$root"
done
echo RETEST-COMPLETE
