[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
for v in slim full; do for a in x86 armsr; do
date -u; echo "$a $v"
nice -n 15 bash ssl.sh "$a" "$v" > "$a-$v-ssl.log" 2>&1 || { tail -15 "$a-$v-ssl.log"; continue; }
done; done
