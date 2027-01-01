[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
for i in $(seq 1 100);do
 if grep -qs 'fulfilled 2 of 2' logs/priOrig.txt;then
  bash finish.sh; exit 0
 fi
 if grep -q 'fulfilled' logs/priOrig.txt;then echo 'incomplete cases';exit 3; fi
 sleep 3
done
exit 2
