[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
while test "$(grep -c ' end ' logs/jobs.log || :)" -lt 47 && ! test -e logs/suite.rc; do sleep 12;done
test "$(cat logs/build.rc)" = 0
python3 -Bu focus/more.py 'ssload load5 is24 pwxr candidate ss 6' 'p2s load5 ow24 p2s candidate tproxy 10' 'nikki repeat5 is24 nkr candidate tun 8' 'sing repeat5 ow24 pwsr candidate update 5' 'up7is vm/life/update5.py is24 upgrade' 'up7ow vm/life/update5.py ow24 upgrade' 'tun8 restore5 is24 nkr candidate tun' 'tun7 restore5 is24 nkr prev tun' 'steady8 link5 ow24 p2s candidate tproxy' 'steady7 link5 ow24 p2s prev tproxy' 'ocra lock5 ow24 ocr candidate lock' 'ocrb lock5 ow24 ocr candidate lock' 'mgr series5 is24 pwxr candidate ss 6'
