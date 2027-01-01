#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
source ./env
for chip in g a53 a72 a76; do
 while ! grep -q "tlsrun-24-$chip " logs/arm;do sleep 10;done
 if ! grep -q ' executed$' logs/tlsrun-24-$chip.log; then
  export GROUP7=loopback-24-$chip
  python3 -Bu arm/tlsrun.py arm24 none arm-check "$chip" >logs/$GROUP7.log 2>&1
  echo "$? $(date -u) $GROUP7" >>logs/arm-rerun
 fi
done
