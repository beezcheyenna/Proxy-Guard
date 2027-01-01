[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
. ./env
for fw in ow24 ow25; do
 for pair in 'stock-switch pwx route' 'stock pwx route' 'redirect-switch pwxr route4' 'sing-switch pws route' 'ongoing pwx duration'; do
  set -- $pair
  python3 -B -u bin/launch.py stability "$fw" "$1" client="$2" activate=0 driver="$3" limit=920 size=336 >"$fw-$1.log" 2>&1 &
 done
done
wait
