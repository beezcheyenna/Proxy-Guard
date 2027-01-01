[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
for v in slim full; do for a in x86 armsr; do
while [ ! -e "$a/$v/sys/usr/lib/libcrypto.a" ] ; do if grep -qE 'Error [12]$|^make: \*\*\*' "$a-$v-ssl.log" 2>/dev/null; then break; fi; sleep 4; done
sleep 2
date -u
nice -n 15 bash curl.sh "$a" "$v" > "$a-$v-curl.log" 2>&1 || tail -15 "$a-$v-curl.log"
done; done
