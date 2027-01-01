[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
set -euo pipefail
umask 077
export TMPDIR="$PWD/tmp" HOME="$PWD/home" PG_SOURCE="$PWD/src"
export PG_LUCI_CBI="${PG_LUCI_CBI:?Specify a matching cbi.js}"
native=${PG_LAB_ROOT}/projects/2.0.2-r4/out/24-x86_64/native
dest=$1
test "$dest" = candidate || test "$dest" = ipk
(cd src; find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum) >logs/server.sha256
cmp logs/source.sha256 logs/server.sha256
for test in setup_ui_test ui_test i18n_test; do node src/tests/"$test".js >logs/"$test".log 2>&1 || { tail -20 logs/"$test".log;exit 1; }; done
python3 -B src/tools/check_docs.py >logs/docs.log
(cd src && python3 -B -m unittest discover -s tools/tests -v) >logs/tools.log 2>&1 || { tail -35 logs/tools.log;exit 1; }
python3 -B src/tools/build_ipk.py --output "$PWD/$dest" --arch x86_64 --native "$native"
python3 -B src/tools/test_sdk_staging.py --packages "$PWD/$dest" --arch x86_64 --native "$native"
(cd "$dest" && sha256sum *.ipk | tee SHA256SUMS && sha256sum -c SHA256SUMS)
if test "$dest" = ipk;then cmp candidate/*.ipk ipk/*.ipk; echo 'PASS identical to installed candidate';fi
