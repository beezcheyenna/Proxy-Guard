#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu -o pipefail
umask 077
cd "$(dirname "$0")"
export CAP7=8
for entry in "$@"; do
  IFS=- read -r scene fw suffix <<< "$entry"
  case "$scene" in
   verify) args="none ui-grid $fw";;
   grid) args="none ui-grid zh-CN fa-IR ru-RU ja-JP en-US";;
   scope) args="none ui-mobile zh-CN";;
   tabs) args="none ui-edge";;
   ops) args="pwxr ui-current";;
   *) args="none ui-grid";;
  esac
  export GROUP7="pkg-$entry"
  (set -C; : > "logs/$GROUP7.log")
  date -u; echo "$entry"
  if ! bash lane.sh python3 -Bu "scripts/$scene/runner.py" "$fw" $args >>"logs/$GROUP7.log" 2>&1; then tail -6 "logs/$GROUP7.log"; fi
done
date -u
