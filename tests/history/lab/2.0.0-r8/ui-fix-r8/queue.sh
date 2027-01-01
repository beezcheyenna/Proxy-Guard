#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
cd "$(dirname "$0")"
until test -e logs/v1-logedge-ow24-a.log; do sleep 4;done
sleep 5
exec bash group.sh v1 'grid im24' 'grid is25' 'grid im25' 'grid ow24' 'verify ow25 d' 'verify is24 d'
