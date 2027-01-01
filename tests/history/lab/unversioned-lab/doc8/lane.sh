#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
cd "$(dirname "$0")"
test "$CAP7" = 8
test -r checks/locked.sha256
case "$GROUP7" in confirm-*|docshots-*) :;; *) sleep 9;; esac
exec 8>>logs/arrival.lock
flock 8
while :; do
 if test "$(awk '/MemAvailable:/{print $2}' /proc/meminfo)" -gt 11534336 && awk '{exit !($1 < 24)}' /proc/loadavg; then
  for id in 0 1 2 3;do
    exec 9>>logs/pair-$id.lock
    if flock -n 9; then
       echo "$(date -u +'%T') $GROUP7 $id" >>logs/pairs.log
       exec 8>&-
       exec "$@"
    fi
    exec 9>&-
  done
 fi
 sleep 3
done
