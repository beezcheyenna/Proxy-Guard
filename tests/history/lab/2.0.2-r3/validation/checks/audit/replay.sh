[ "${PG_HISTORY:-}" = disconnected ] || { echo "Isolated historical fixture required" >&2; exit 99; }
set -euo pipefail
name=$1
p=luci-app-proxy-guard
T=$PWD/sdk-$name
st=$T/build_dir/$(basename "$T"/staging_dir/target-*)/$p-2.0.2
cp -a src/package/. "$T/package/$p/"
export STAGING_DIR=$(echo "$T"/staging_dir/target-*) PATH="$T/staging_dir/host/bin:/usr/bin:/bin" TOPDIR="$T" OPENWRT_BUILD=1 SOURCE_DATE_EPOCH=1767225600
make -C "$T/package/$p" CONFIG_PACKAGE_luci-app-proxy-guard=m V=s -o "$st/.built" -W "$st/.built" "$st/.pkgdir/$p.installed" >"logs/$name.log" 2>&1
cmp src/package/root/usr/lib/proxy-guard/extensions.lua "$st/.pkgdir/$p/usr/lib/proxy-guard/extensions.lua"
python3 -B qa-package.py "$name" >logs/qa-"$name".log 2>&1 || { tail -10 logs/qa-"$name".log; exit 1; }
for i in out/"$name"/native/*;do cmp "$i" "../../r3/$i";done
tail -1 logs/qa-"$name".log | head -c200
