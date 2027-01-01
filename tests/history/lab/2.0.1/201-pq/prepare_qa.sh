[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
dest=$PWD/candidate
keyroot=$(mktemp -d "$TMPDIR/test-keys-XXXXXXXX")
trap 'rm -f "$keyroot/private.test"; rmdir "$keyroot"' EXIT
mkdir -p public-test signed "$dest"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$keyroot/private.test" 2>/dev/null
openssl pkey -in "$keyroot/private.test" -pubout -out public-test/proxy-guard-local.pem
cp public-test/proxy-guard-local.pem "$dest/"
apk=$PWD/sdk-25-x86_64/staging_dir/host/bin/apk
for a in x86_64 aarch64_generic aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76; do
  d=$PWD/signed/$a
  ipk="$PWD/out/24-$a"
  v="$PWD/out/25-$a"
  for j in $(seq 1 150); do
    if [[ -s $v/result.json && -s $ipk/result.json ]];then break; fi
    if grep -Eq "(24|25)-$a (compile error|QA failed)" logs/build.log; then exit 1; fi
    sleep 3
  done
  test -s "$v/result.json" && test -s "$ipk/result.json"
  python3 -B src/tools/build_apk.py --output "$d" --arch "$a" --native "$v/native" --apk-tool "$apk" --sign-key "$keyroot/private.test" --keys-dir "$PWD/public-test"
  python3 -B src/tools/test_apk_artifacts.py --apk-tool "$apk" --keys-dir "$PWD/public-test" --native "$v/native" --apks "$d" --ipks "$ipk" --arch "$a"
  cmp <("$apk" adbdump --format json "$d"/*.apk) <("$apk" adbdump --format json "$v"/*.unsigned.apk)
  cp "$d"/*.apk "$ipk"/*.ipk "$dest/"
  if [[ $a == x86_64 ]]; then (cd "$dest" && sha256sum *ipk *apk proxy-guard-local.pem) > x86.sha256; echo X86_READY; fi
done
(cd "$dest" && sha256sum *.apk *.ipk proxy-guard-local.pem > SHA256SUMS && sha256sum -c --quiet SHA256SUMS)
echo ALL_SIGNED_QA
