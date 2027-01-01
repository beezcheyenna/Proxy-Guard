#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
# Run in a fresh copy of this kit next to the r10 archive, src and candidate folder.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
test "$#" -eq 1
case $1 in
first|replay) label=$1 ;;
*) exit 2 ;;
esac
mkdir "$label"
cp cbi.py offline.py run.py final_round.py package_check.py summarize.py mac.json "$label"/
cd "$label"
mkdir logs keys tmp home src public
archive=../../proxy-guard-source-2.0.0-r10-internal.tar.gz
[[ $(sha256sum "$archive" |cut -d' ' -f1) == 093321ace03d1d5a6133ae88c8fcd5eb564caa88f3103117dc6517e27bc95a13 ]]
[[ $(sha256sum ../../candidate/SHA256SUMS |cut -d' ' -f1) == 861581c8aec3345df4637b13d4ec13640c1cfc77ede28619cef6122509e6079d ]]
(cd ../../candidate && sha256sum -c SHA256SUMS)
tar xf "$archive" -C src --strip-components=1
tar xf ../../candidate/proxy-guard-source-2.0.0-r10.tar.gz -C public --strip-components=1
cp ../../candidate/proxy-guard-local.pem keys/
{
 date -u
 uname -srm
 cat /etc/os-release
 python3 --version
 gcc --version
 node --version
 sha256sum "$archive" ../../candidate/SHA256SUMS
 cat ../../candidate/SHA256SUMS
} >logs/environment.txt
python3 -B offline.py python3 -Bu package_check.py packages >logs/packages.log 2>&1
for tree in src public; do
 python3 -B offline.py python3 -B "$tree/tools/check_docs.py" >"logs/docs-$tree.log" 2>&1
done
python3 -B offline.py python3 -B cbi.py >logs/cbi.txt 2>&1
python3 -B offline.py python3 -Bu final_round.py "$label" >logs/commands.log 2>&1
python3 -B offline.py python3 -B summarize.py "$label"
diff -U1 --label source/tests/ui_test.js --label r10-fixture/tests/ui_test.js src/tests/ui_test.js "tmp/$label/ipk/tests/ui_test.js" >logs/fixture.diff || test $? -eq 1
cmp "tmp/$label/ipk/tests/ui_test.js" "tmp/$label/apk/tests/ui_test.js"
python3 -B offline.py python3 -B - "$label" >logs/original-fixture.log 2>&1 <<'PY'
from pathlib import Path as P
import sys,subprocess,os
for fmt in ['ipk','apk']:
 base=P.cwd()/'tmp'/sys.argv[1]/fmt
 os.environ['PG_SOURCE']=str(base)
 print('Original test fixture against',fmt,flush=True)
 subprocess.run(['node','src/tests/ui_test.js'],check=True)
PY
date -u
