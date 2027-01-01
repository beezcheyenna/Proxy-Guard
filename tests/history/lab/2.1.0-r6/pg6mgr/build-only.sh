[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -eu
export HOME=$A/home TMPDIR=$A/tmp PG_SOURCE=$A/src
export STAGING_DIR=$(echo "$W"/sdk-24-x86_64/staging_dir/target-*)
export PATH=$(echo "$W"/sdk-24-x86_64/staging_dir/toolchain-*/bin):$PATH
export SOURCE_DATE_EPOCH=1767225600
s=$(echo "$W"/sdk-24-x86_64/build_dir/target-*/luci-app-proxy-guard-2.1.0)
cd "$A/test";cp "$s"/{common.o,permit.o,inventory.o} .
cp -a ../src/package/src/* .
bash observe.sh
x86_64-openwrt-linux-musl-strip --strip-unneeded -o before.so proxy_guard_observe.so
cmp before.so "$R"/native/proxy_guard_observe.so
echo "original matched"
sed -i 's/if (role!=PW_CORE) return 0;/if (role!=PW_CORE \&\& role!=PW_MANAGER) return 0;/' lease-early.h
diff -u "$R"/src/package/src/lease-early.h lease-early.h >../test-only.diff || test "$?" = 1
cat ../test-only.diff
cp lease-early.h ../src/package/src/
bash observe.sh
x86_64-openwrt-linux-musl-strip --strip-unneeded -o "$A/native/proxy_guard_observe.so" proxy_guard_observe.so
cd "$A"; mkdir -p probe
python3 -B src/tools/build_ipk.py --output "$A/probe" --arch x86_64 --native "$A/native"
python3 -B src/tools/test_sdk_staging.py --packages "$A/probe" --arch x86_64 --native "$A/native"
(cd probe;sha256sum *.ipk | tee SHA256SUMS)
(cd candidate;sha256sum -c SHA256SUMS)
python3 - <<'PY'
from pathlib import Path as P
import json
def r(x):
 return json.loads((P(x)/'files.json').read_text())['luci-app-proxy-guard']['files']
a,b=r('candidate'),r('probe')
print([x for x in a if a[x]!=b[x]])
assert a.keys()==b.keys() and [x.split('/')[-1] for x in a if a[x]!=b[x]]==['proxy_guard_observe.so']
PY
date -u
