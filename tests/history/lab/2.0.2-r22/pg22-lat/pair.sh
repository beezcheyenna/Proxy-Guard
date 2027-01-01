[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
umask 077
cd "$(dirname "$0")"
tag=$1
date -u
bash client/wave "$tag" ss:is24-pwxr tproxy:ow24-p2s
