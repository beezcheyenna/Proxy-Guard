[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu -o pipefail
cd "$W"
rel=$1
case "$rel" in 24|25) :;; *) exit 1;; esac
mkdir -p "build/media-$rel"; cd "build/media-$rel"
cp -r "$W/src/tests" .
mkdir -p package/root
cp "$W/build/package/Makefile" package/
cp "$p/guest/"* .
cp "$W/packages/"*.ipk .; cp "$W/packages/"*.pem .
if [ "$rel" = 25 ]; then cp "$W/packages/"*.apk .;fi
cp -r "$W/packages/old101" .
tar xzOf ./*.ipk ./data.tar.gz | tar xz -C package/root
sed -i -e 's/1\.0\.2-r1/1.0.2-r4/g' -e 's/1\.0\.2-1/1.0.2-4/g' -e 's/len(info)==94/len(info)==97/g' check.py install.sh
sha256sum *.pem *.ipk >local.sha256
if [ "$rel" = 25 ]; then sha256sum *.apk >>local.sha256; fi
python3 - <<'PY'
from pathlib import Path as P
import hashlib,json,os
root=P('package/root')
items={'/'+str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(root.rglob('*')) if p.is_file()}
assert len(items)==98 and items.get('/usr/lib/proxy-guard/passwall-batch.lua')
assert {k.lstrip('/'):v for k,v in items.items()}==json.load(open(P(os.environ['W'])/'packages/files.json'))['luci-app-proxy-guard']['files']
P('files.json').write_text(json.dumps({'luci-app-proxy-guard':{'files':items}},indent=1))
del items['/etc/config/proxy_guard']
P('runtime-manifest.json').write_text(json.dumps({'files':items},indent=1))
PY
test -x package/root/usr/lib/pm-utils/sleep.d/99proxy-guard
test -x package/root/etc/init.d/proxy-guard
cp "$W"/build/pmunit/extracted/usr/lib/pm-utils/{pm-functions,functions} .
echo "test -x /usr/lib/pm-utils/sleep.d/99proxy-guard" >> verify.sh

img="$v/base/driver-$rel.raw"
test ! -e "$img"
truncate -s 56M "$img.part"
mkfs.ext4 -Fq -m0 -L PGLAB102 -d "$PWD" "$img.part"
chmod 400 "$img.part"
mv "$img.part" "$img"
sha256sum "$img" >"$out/setup/driver-$rel.sha256"
