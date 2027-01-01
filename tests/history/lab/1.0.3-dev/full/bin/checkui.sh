[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
cd "$B/ui"
export E="$B/ui" PYTHONPATH="$W/bin"
while [ "$(python3 -c "import json;print(json.load(open('$out/progress.json'))['counts'].get('running',0))")" -gt 14 ];do sleep 5;done
while read -r fw kind rev;do
 echo "started $fw $kind"
 if python3 -Bu runner.py "$fw" "$kind" "$rev" > "$kind.log" 2>&1 </dev/null;then echo "pass $fw $kind";else echo "review $fw $kind";fi
done <jobs.txt
printf '15\n' > "$out/cap.tmp";mv "$out/cap.tmp" "$out/cap"
