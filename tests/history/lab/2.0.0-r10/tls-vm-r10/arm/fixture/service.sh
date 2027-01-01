#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
cd /mnt/pg/loopback
sha256sum -c sha
test -e /etc/ssl/certs/ca-certificates.crt
test ! -x /usr/bin/curl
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
