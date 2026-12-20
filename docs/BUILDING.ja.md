# ビルドと検証

[English](BUILDING.md) · [简体中文](BUILDING.zh-CN.md) · [日本語](BUILDING.ja.md) · [Русский](BUILDING.ru.md) · [فارسی](BUILDING.fa.md)

対象ファームウェアに合う SDK で Proxy Guard をビルドします。opkg を使用する環境では、独立した IPK ビルドツールも使用できます。

翻訳はコンパイル済みです。翻訳を変更した場合のみ翻訳コマンドを実行します。IPK を個別に作る場合、`--native` には対象の SDK でビルドした 3 つのバイナリを含むディレクトリを指定します。

`proxy-guard-core` · `proxy_guard_native.so` · `proxy_guard_observe.so`

```sh
python3 -B tools/build_translations.py /path/to/po2lmo
python3 -B tools/build_ipk.py --arch x86_64 --native /path/to/x86_64
```

SDK で IPK または APK を作る場合は、`package` ディレクトリを対応する OpenWrt SDK の `package/proxy-guard` にコピーします。依存パッケージのフィードを準備し、SDK のルートで `make menuconfig` を実行します。「LuCI → 3. Applications」で `luci-app-proxy-guard` が選択済みか確認します。未選択の場合は `<M>` を選び、設定を保存してからビルドします。

```sh
make package/proxy-guard/compile V=s
find bin/packages \( -name 'luci-app-proxy-guard-*.apk' -o -name 'luci-app-proxy-guard_*.ipk' \)
```

[互換性](COMPATIBILITY.ja.md) · [テストマトリクス](TEST-MATRIX.ja.md) · [インストール](USAGE.ja.md)
