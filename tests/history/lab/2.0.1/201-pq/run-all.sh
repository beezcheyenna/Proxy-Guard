#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -u
for t in 25-x86_64 24-aarch64_cortex-a72 24-x86_64 25-aarch64_cortex-a72 24-aarch64_generic 25-aarch64_generic 24-aarch64_cortex-a53 25-aarch64_cortex-a53 24-aarch64_cortex-a76 25-aarch64_cortex-a76; do
 (
 if bash sdk.sh "$t" >logs/"$t".log 2>&1; then
   echo "$t built"
   if nice -n 12 bash qa.sh "$t" >logs/qa-"$t".log 2>&1; then echo "$t QA OK"; else echo "$t QA failed"; tail -8 logs/qa-"$t".log|cut -c1-180; fi
 else echo "$t compile error"; tail -8 logs/"$t".log|cut -c1-160;fi
 ) &
done
wait
