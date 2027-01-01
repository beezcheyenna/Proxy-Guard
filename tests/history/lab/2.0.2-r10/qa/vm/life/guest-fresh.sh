#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
test -e /etc/pgvm-fixture && test -e /.proxy-guard-test-root
test -z "$(ip -4 route show default)" && test -z "$(ip -6 route show default)"
umask 077
printf '%s\n' '{"password":""}' > "$PG_TEST_LOGIN"
if command -v apk >/dev/null; then apk --no-network --keys-dir /mnt/pg-test verify /mnt/pg-test/*.apk;fi
python3 -Bu /src/tests/native_standard_install.py /mnt/pg-test /mnt/pg-evidence/standard.json --reinstall-clean --existing-session
uci export proxy_guard > /mnt/pg-evidence/fresh.uci
sha256sum /etc/config/proxy_guard > /mnt/pg-evidence/fresh.sha

