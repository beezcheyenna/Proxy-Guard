# 构建与校验

[English](BUILDING.md) · [简体中文](BUILDING.zh-CN.md) · [日本語](BUILDING.ja.md) · [Русский](BUILDING.ru.md) · [فارسی](BUILDING.fa.md)

使用目标固件对应的 SDK 构建 Proxy Guard。使用 opkg 的系统也可以用独立工具构建 IPK。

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
