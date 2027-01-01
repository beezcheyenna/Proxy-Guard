#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
source ./env
for f in pull-index resolver fetch build qmodules; do echo $(date -u) $f;python3 -Bu lab/feeds/$f.py "$1";done
chmod 400 lab/feeds/deps-$1.raw
