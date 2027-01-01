[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
cd "$W"
bash bin/media.sh "$1"
for fw in ow"$1" im"$1" is"$1"; do
 python3 -Bu bin/stage.py "$fw" guard probe >"logs/prep-$fw.log" 2>&1 &
done
wait
for fw in ow"$1" im"$1" is"$1"; do tail -n 2 "logs/prep-$fw.log";done
