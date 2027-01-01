[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
python3 -Bu jobs.py 'renew-A candidate renewcheck ow24 p2s tproxy 6 0 none' 'renew-B probe renewcheck ow24 p2s tproxy 6 0 none' 'busy-B probe matched is24 pwxr ss 6 6 power' 'busy-A candidate matched is24 pwxr ss 6 6 power'
