#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu -o pipefail
export CAP7=8
umask 077
for id in "$@"; do
  case $id in
    04) args='ow25 pwxr ui-current';;
    02) args='ow24 pwxr ui-live cancel';;
    05) args='ow24 none ui-all';;
    03) args='is25 pwxr ui-live close';;
    01r) args='is24 pwxr ui-live keep';;
    05r) args='ow24 none ui-prior';;
    06) args='ow24 none ui-edge';;
    api) args='ow25 pwxr ui-api';;
    *) exit 63;;
  esac
  export GROUP7="tls-ui-$id-$(date -u +%H%M%S)"
  log=ui/logs/$GROUP7.log
  (set -C; : > "$log")
  echo "starting $GROUP7" | tee -a ui/logs/runs
  if python3 -Bu "scripts/ui-$id/runner.py" $args >>"$log" 2>&1;then
    echo "finished $GROUP7" | tee -a ui/logs/runs
  else
    echo "failed $GROUP7" | tee -a ui/logs/runs
    tail -10 "$log"; exit 1
  fi
done
