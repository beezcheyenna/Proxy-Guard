#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu -o pipefail
umask 077
export CAP7=8
while read -r k d fw client scene args; do
 export GROUP7=wizard-$k
 test -e "scripts/$d/runner.py"
 node --check "scripts/$d/ui/check.cjs"
 (set -C; : >"wizard/$GROUP7.log")
 until test -s checks/locked.sha256; do sleep 4; done
 sha256sum -c --quiet <(echo "$(cat checks/locked.sha256)  candidate/SHA256SUMS")
 date -u
 echo "$k $d $fw $client $scene $args"
 if ! bash lane.sh python3 -Bu "scripts/$d/runner.py" "$fw" "$client" "$scene" $args >>"wizard/$GROUP7.log" 2>&1; then tail -c 500 "wizard/$GROUP7.log";fi
 date -u
done < "$1"

