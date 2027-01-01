#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
# Copy this kit into a new folder next to candidate/ and the r8 internal tarball.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
for p in src public keys tmp home ; do if [[ -e $p ]]; then echo "Use a fresh kit directory, $p already exists"; exit 1; fi; done
mkdir -p logs keys tmp home src public
archive=../proxy-guard-source-2.0.0-r8-internal.tar.gz
[[ $(sha256sum "$archive" |cut -d' ' -f1) == 6e51bbee8437fd32ffdfd9b07efe4e7b5c9d6e10ea8e53e4c0fd9158709ab062 ]]
[[ $(sha256sum ../candidate/SHA256SUMS |cut -d' ' -f1) == 3a914d11e39014d21b255a8e81ffc795aed5743a7e8ced2789c5ccec64990a52 ]]
(cd ../candidate && sha256sum -c SHA256SUMS)
tar xf "$archive" -C src --strip-components=1
tar xf ../candidate/proxy-guard-source-2.0.0-r8.tar.gz -C public --strip-components=1
cp ../candidate/proxy-guard-local.pem keys/
python3 -B offline.py python3 -Bu package_check.py packages1 >logs/packages1.log 2>&1
python3 -B offline.py python3 -B cbi.py >logs/cbi1.txt 2>&1
python3 -B offline.py python3 -Bu final_round.py replay >logs/replay.log 2>&1
python3 -B offline.py python3 -B summarize.py replay
