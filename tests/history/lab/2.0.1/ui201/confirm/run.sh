#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
cd "$(dirname "$0")"/..
key="$1"; fw="$2"; shift 2
export CAP7=8 GROUP7=confirm-"$key"
until test -s checks/locked.sha256;do sleep 4; done
node --check "scripts/confirm$key/ui/check.cjs"
test "$(sha256sum candidate/SHA256SUMS|cut -d ' ' -f 1)" = "$(cat checks/locked.sha256)"
( cd candidate; sha256sum --quiet -c SHA256SUMS )
( cd src; sha256sum --quiet -c ../source.sha256 )
set -C
{ date -u; echo "$GROUP7 $fw $*"; sha256sum scripts/confirm"$key"/{runner.py,ui_run.py,ui/check.cjs,ui/expect.json,guest/suite.py}; } >confirm/$key.log
bash lane.sh python3 -Bu "scripts/confirm$key/runner.py" "$fw" pwxr ui-current "$@" 2>&1 |tee -a confirm/$key.log
date -u

