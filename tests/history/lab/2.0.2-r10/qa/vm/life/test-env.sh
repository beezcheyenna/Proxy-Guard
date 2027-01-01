#!/bin/sh
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
d=/mnt/pg-test/py
python3 -B -c 'import ssl,sys;print(sys.version,ssl.OPENSSL_VERSION)'
if python3 -B -c 'import ssl,sys;sys.exit(0 if ssl.OPENSSL_VERSION_INFO>=(3,5) else 1)';then
 echo "native TLS fixture selected"
 exec python3 -Bu "$@"
fi
echo "portable TLS server selected"
export PYTHONHOME=$d
exec "$d/lib/ld-linux-x86-64.so.2" --library-path "$d/lib" "$d/bin/python3.14" -sSBu "$@"
