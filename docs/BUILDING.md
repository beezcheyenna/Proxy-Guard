# Build and verify

[English](BUILDING.md) · [简体中文](BUILDING.zh-CN.md) · [日本語](BUILDING.ja.md) · [Русский](BUILDING.ru.md) · [فارسی](BUILDING.fa.md)

Build Proxy Guard with the SDK for your target firmware, or use the standalone IPK builder for an opkg system.

The source includes compiled translations. Run the translation command only after editing a catalog. For a standalone IPK, point `--native` at the directory containing the three binaries built with the target SDK.

`proxy-guard-core` · `proxy_guard_native.so` · `proxy_guard_observe.so`

```sh
python3 -B tools/build_translations.py /path/to/po2lmo
python3 -B tools/build_ipk.py --arch x86_64 --native /path/to/x86_64
```

For an SDK build of either format, copy the `package` directory into the matching OpenWrt SDK as `package/proxy-guard`. Prepare the feeds for the listed dependencies. From the SDK root, run `make menuconfig` and confirm that `luci-app-proxy-guard` is selected under **LuCI → 3. Applications**. Select `<M>` if it is unset, save the configuration, then build the package.

```sh
make package/proxy-guard/compile V=s
find bin/packages \( -name 'luci-app-proxy-guard-*.apk' -o -name 'luci-app-proxy-guard_*.ipk' \)
```

[Compatibility](COMPATIBILITY.md) · [Test matrix](TEST-MATRIX.md) · [Installation](USAGE.md)
