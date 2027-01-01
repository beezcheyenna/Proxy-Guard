#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for i in $(seq 1 450); do
 if grep -qE '^(finished|failed) tls-ui-05-151533' ui/logs/runs || test -e ui/extra-slot-approved; then
   exec bash ui/dispatch.sh api
 fi
 sleep 1
done
echo "Timed out before API slot" >&2
exit 1
