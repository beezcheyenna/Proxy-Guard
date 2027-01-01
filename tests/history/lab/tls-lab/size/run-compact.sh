[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
for a in x86 armsr;do
for step in ssl curl link;do
bash compact-$step.sh "$a" compact >"$a-compact-$step.log" 2>&1 || { tail -8 "$a-compact-$step.log"; break; }
done; done
