#!/bin/bash
[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
# Repackage from the verified x86_64 SDK outputs inside the private Ubuntu build workspace.
set -euo pipefail
umask 077
cd ${PG_LAB_ROOT}/projects/2.0.2-r18/final
stage=$PWD/out/24-x86_64
export HOME="$PWD/home" TMPDIR="$PWD/tmp"
(cd src; sha256sum --quiet -c ../logs/source.sha256)
test "$(sha256sum "$stage/native/proxy_guard_native.so" | cut -d' ' -f1)" = 1f9a0e8145003eb46f63330cb4817ef14a76e7ce5ca26324caf987489f4faa63
dest=$(mktemp -d "$PWD/tmp/ipk.XXXXXXXX")
python3 -B src/tools/build_ipk.py --output "$dest" --arch x86_64 --native "$stage/native"
python3 -B src/tools/test_sdk_staging.py --packages "$dest" --arch x86_64 --native "$stage/native"
(cd "$dest";sha256sum -c "$stage/SHA256SUMS")
cmp "$stage"/*.ipk "$dest"/*.ipk
echo 'PASS identical to tested IPK using the same native files'
