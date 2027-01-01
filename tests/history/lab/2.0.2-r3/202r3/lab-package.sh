[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
umask 077
ver=$1
source_root=$2
[[ $ver == r[23] ]]
dir=$PWD/$ver
mkdir "$dir/kit" "$dir/checks"
kr=$(mktemp -d /dev/shm/pg-test.XXXXXXXX)
trap 'rm -f "$kr/private.test"; rmdir "$kr"' EXIT
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$kr/private.test" 2>/dev/null
openssl pkey -in "$kr/private.test" -pubout -out "$dir/kit/proxy-guard-local.pem"
export STAGING_DIR=$(echo "$source_root"/sdk-25-x86_64/staging_dir/target-*)
python3 -B "$dir"/src/tools/build_apk.py --output "$dir/kit" --arch x86_64 --native "$source_root/out/25-x86_64/native" --apk-tool "$source_root/sdk-25-x86_64/staging_dir/host/bin/apk" --sign-key "$kr/private.test" --keys-dir "$dir/kit"
cd "$dir/kit"
sha256sum *.apk *.pem | tee SHA256SUMS
sha256sum SHA256SUMS | cut -d' ' -f1 > ../checks/locked.sha256
python3 -B - "$ver" <<'PY'
import sys,json,pathlib as p
P=p.Path
P('../checks/'+sys.argv[1]+'.json').write_text(json.dumps(dict(sha=P('../checks/locked.sha256').read_text().strip(),items={y:x for x,y in map(str.split,P('SHA256SUMS').read_text().splitlines())}),indent=2))
PY
