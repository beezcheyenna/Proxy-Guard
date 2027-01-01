[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
case "${PG_LAB_ROOT:-}" in
    ''|/|*[!a-zA-Z0-9_./-]*) echo 'Use a dedicated absolute PG_LAB_ROOT' >&2; exit 99 ;;
    /*) ;;
    *) exit 99 ;;
esac
[ -f "$PG_LAB_ROOT/.proxy-guard-test-root" ] && [ "$(cd "$PG_LAB_ROOT" && pwd -P)" = "$PG_LAB_ROOT" ] || exit 99
set -euo pipefail
export S="$W/sdk-25-x86_64" X="$R/builds/25-x86_64"
D=${PG_LAB_ROOT}/projects/2.1.0-r8/ipk
(cd "$D"; sha256sum -c SHA256SUMS)
test "$(sha256sum "$D"/*.ipk |cut -d' ' -f1)" = e778613af3061a74012dd9003e884fa7db28abbdaa56c3b1f32afcaf35ef0ae0
python3 -B "$R/package.py" 25-x86_64 2>&1|tee "$R/logs/25-x86_64.package.log"
python3 -B src/tools/test_apk_artifacts.py --apk-tool "$S/staging_dir/host/bin/apk" --apks "$X" --arch x86_64 --native "$X/native" --keys-dir "$W/pub" --ipks "$D" | tee "$R/logs/25-x86_64.match.log"
cp "$X"/*.apk "$W"/pub/pg210r8-doc-test.pem "$R/doc25/"
(cd "$R/doc25"; sha256sum *.apk *.pem > SHA256SUMS; cat SHA256SUMS; sha256sum SHA256SUMS; sha256sum -c SHA256SUMS)

