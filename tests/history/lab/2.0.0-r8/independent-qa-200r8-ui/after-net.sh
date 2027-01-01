[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -e
while [ -d staging/19ec8142 ];do sleep 4;done
bash details.sh buttons.ow25 buttons.ow24
