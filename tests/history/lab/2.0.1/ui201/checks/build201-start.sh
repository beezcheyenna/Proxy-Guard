#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail; umask 077
cd "$(dirname "$0")"
export HOME=$PWD/home TMPDIR=$PWD/tmp PYTHONDONTWRITEBYTECODE=1
(cd dl; printf '%s  %s\n' 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 openssl-3.5.10.tar.gz 8dadd7d2536a314f982ad05a651b713f426bf7d02cc2c76cffb9796f2218e6c5 curl-8.23.0.tar.xz | sha256sum -c -)
for v in 24 25; do
 (bash build201-sdk.sh "$v"-x86_64 > "$v".log 2>&1 && echo "$v built" || { tail -n7 "$v".log|cut -c1-155; exit 1; }) &
 pids[$v]=$!
done
status=0
for v in 24 25;do wait "${pids[$v]}" || status=1; done
exit $status
