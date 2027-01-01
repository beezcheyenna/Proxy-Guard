# Build and verify

[English](BUILDING.md) · [简体中文](BUILDING.zh-CN.md) · [日本語](BUILDING.ja.md) · [Русский](BUILDING.ru.md) · [فارسی](BUILDING.fa.md)

Build Proxy Guard with the SDK for your target firmware, or use the standalone IPK builder for an opkg system.

The build host needs GNU Make, Bash, Perl, CMake and Ninja. Use the SDK’s GCC toolchain with link-time optimization (LTO). The SDK downloads `nghttp2-1.72.0.tar.xz`, `openssl-4.1.1.tar.gz` and `curl-8.23.0.tar.xz` and checks their pinned SHA-256 hashes. For an offline build, put all three archives in the SDK download cache in advance.

The SDK sets `PG_CROSS` and `PG_DL_DIR` automatically. When invoking `package/src/Makefile` directly, use the same SDK environment, pass the target compiler prefix (including the trailing hyphen) as `PG_CROSS` and the absolute path to the download cache as `PG_DL_DIR`.

The SDK links nghttp2, OpenSSL and libcurl statically into `proxy_guard_native.so`. The router still needs `ca-bundle` for trusted certificates. To apply fixes to any embedded library, update its version, hash and license records, then rebuild and upgrade Proxy Guard. Updating the system libraries alone leaves the embedded copies unchanged.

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
