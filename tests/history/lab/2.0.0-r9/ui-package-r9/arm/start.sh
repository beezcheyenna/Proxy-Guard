#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
cd "$(dirname "$0")"
sha=$1
python3 -B prepare.py "$sha"
python3 -Bu reference.py "$sha" > logs/reference.log 2>&1
{ qemu-system-aarch64 --version; date -u; uptime; df -h .; free -h; sha256sum *.py *.sh reference.json; } > logs/environment.log
python3 -Bu matrix.py fresh | tee logs/matrix-fresh.log
python3 -B audit.py --save | tee logs/audit.txt
python3 -B closeout.py | tee logs/closeout.txt
python3 -B report.py
find . -type f ! -name files.sha256 -print0 | sort -z | xargs -0 sha256sum > files.sha256
