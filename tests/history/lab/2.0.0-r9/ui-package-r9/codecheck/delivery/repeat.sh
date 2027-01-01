#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
# Run in a fresh copy of this kit next to the r9 archive, src and candidate folder.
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
archive=../../proxy-guard-source-2.0.0-r9-internal.tar.gz
[[ $(sha256sum "$archive" |cut -d' ' -f1) == f5cca2edf8720809f12947cc58d9b46d3a2160170040972f28db5a72d44285e7 ]]
[[ $(sha256sum ../../candidate/SHA256SUMS |cut -d' ' -f1) == af99a2f2f8c8da3af4cbb8d1b24c08dd710daf08f5b4b05a0abc3af71ba91cba ]]
(cd ../../candidate && sha256sum -c SHA256SUMS)
tar xf "$archive" -C src --strip-components=1
tar xf ../../candidate/proxy-guard-source-2.0.0-r9.tar.gz -C public --strip-components=1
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
diff -U1 --label source/tests/ui_test.js --label r9-fixture/tests/ui_test.js src/tests/ui_test.js "tmp/$label/ipk/tests/ui_test.js" >logs/fixture.diff || test $? -eq 1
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
