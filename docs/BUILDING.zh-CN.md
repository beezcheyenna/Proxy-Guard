# 构建与校验

[English](BUILDING.md) · [简体中文](BUILDING.zh-CN.md) · [日本語](BUILDING.ja.md) · [Русский](BUILDING.ru.md) · [فارسی](BUILDING.fa.md)

使用目标固件对应的 SDK 构建 Proxy Guard。使用 opkg 的系统也可以用独立工具构建 IPK。

构建主机需要 GNU Make、Bash、Perl、CMake 和 Ninja。请使用支持链接时优化（LTO）的 SDK GCC 工具链。SDK 会下载 `nghttp2-1.72.0.tar.xz`、`openssl-4.1.1.tar.gz` 和 `curl-8.23.0.tar.xz`，并按预设的 SHA-256 值校验。离线构建前，请将三个源码包放入 SDK 下载缓存。

SDK 会自动设置 `PG_CROSS` 和 `PG_DL_DIR`。如直接调用 `package/src/Makefile`，请在同一 SDK 环境中将 `PG_CROSS` 设为目标交叉编译器前缀（含末尾的连字符），将 `PG_DL_DIR` 设为下载缓存的绝对路径。

SDK 将 nghttp2、OpenSSL 和 libcurl 静态链接到 `proxy_guard_native.so`。路由器仍需安装 `ca-bundle` 来提供受信任的证书。系统库升级不会更新内置库。要应用上游修复，请更新对应的版本、校验值和许可记录，重新构建并升级 Proxy Guard。

源码已包含编译好的翻译。仅在修改译文后运行翻译命令。单独打包 IPK 时，`--native` 指向使用目标 SDK 编译出的三个二进制文件所在目录。

`proxy-guard-core` · `proxy_guard_native.so` · `proxy_guard_observe.so`

```sh
python3 -B tools/build_translations.py /path/to/po2lmo
python3 -B tools/build_ipk.py --arch x86_64 --native /path/to/x86_64
```

使用 SDK 构建 IPK 或 APK 时，将 `package` 目录复制到对应 OpenWrt SDK 的 `package/proxy-guard`。准备依赖的软件源后，在 SDK 根目录运行 `make menuconfig`，确认「LuCI → 3. Applications」中的 `luci-app-proxy-guard` 已选中。未选中时设为 `<M>`，保存配置后再编译并查找产物。

```sh
make package/proxy-guard/compile V=s
find bin/packages \( -name 'luci-app-proxy-guard-*.apk' -o -name 'luci-app-proxy-guard_*.ipk' \)
```

[兼容性](COMPATIBILITY.zh-CN.md) · [测试矩阵](TEST-MATRIX.zh-CN.md) · [安装指南](USAGE.zh-CN.md)
