[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
umask 077
suite=$1; label=$2;level=$3; num=$4;mode=$5; shift 5
test ! -e "logs/$label.log"
export CMPREV=7 TRIAL7="$label" PGLABVER=2.1.0-r7
( r=0; python3 -Bu "vm/$suite/route.py" ow24 p2s candidate tproxy "$num" 6 "$mode" "$level" "$@" >"logs/$label.log" 2>&1||r=$?; echo "$r" >"logs/$label.rc"; exit "$r" )
