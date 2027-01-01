#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
cd /mnt/pg/loopback
sha256sum -c sha
test -e /etc/ssl/certs/ca-certificates.crt
test ! -x /usr/bin/curl
ip link show lo
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
ip link set lo up
if ! ip -4 addr show dev lo | grep -q '127.0.0.1/8'; then ip addr add 127.0.0.1/8 dev lo; fi
ip addr show lo
ip route get 127.0.0.1
./loopback serve.crt synthetic.key > /tmp/arm-loopback.log 2>&1 &
pid=$!
for _ in $(seq 1 50);do
 if grep -q '^ready$' /tmp/arm-loopback.log;then break;fi
 if ! kill -0 "$pid" 2>/dev/null;then cat /tmp/arm-loopback.log;exit 21;fi
 sleep 1
done
grep -q '^ready$' /tmp/arm-loopback.log
CURL_CA_BUNDLE=/mnt/pg/loopback/trust.crt lua client.lua || { cat /tmp/arm-loopback.log;exit 22; }
wait "$pid" || { cat /tmp/arm-loopback.log;exit 23; }
cat /tmp/arm-loopback.log
grep -q '^TLSv1.2 .* unit.test curl/8.23.0$' /tmp/arm-loopback.log
grep -q '^TLSv1.3 .* unit.test curl/8.23.0$' /tmp/arm-loopback.log
grep -q '^mismatch rejected$' /tmp/arm-loopback.log
echo ARM-loopback-TLS-pass
