#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
cd "$(dirname "$0")"
export TMPDIR="$PWD/tmp" HOME="$PWD/home"
until test -f ../READY; do sleep 2; done
python3 -Bu reference.py "$(sha256sum ../candidate/SHA256SUMS|cut -d' ' -f1)" | tee logs/reference.log
python3 -Bu matrix.py fresh 24-g 25-g 24-a76 25-a76
