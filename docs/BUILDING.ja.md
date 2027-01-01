# ビルドと検証

[English](BUILDING.md) · [简体中文](BUILDING.zh-CN.md) · [日本語](BUILDING.ja.md) · [Русский](BUILDING.ru.md) · [فارسی](BUILDING.fa.md)

対象ファームウェアに合う SDK で Proxy Guard をビルドします。opkg を使用する環境では、独立した IPK ビルドツールも使用できます。

ビルドホストには GNU Make、Bash、Perl、CMake、Ninja が必要です。リンク時最適化（LTO）に対応した SDK の GCC ツールチェーンを使います。SDK は `nghttp2-1.72.0.tar.xz`、`openssl-4.1.1.tar.gz` と `curl-8.23.0.tar.xz` をダウンロードし、指定の SHA-256 値と照合します。オフラインでビルドする場合は、事前に3 つとも SDK のダウンロードキャッシュに置いてください。

SDK は `PG_CROSS` と `PG_DL_DIR` を自動設定します。`package/src/Makefile` を直接呼び出す場合は、同じ SDK 環境で `PG_CROSS` にターゲットのクロスコンパイラの接頭辞（末尾のハイフンを含む）を、`PG_DL_DIR` にダウンロードキャッシュの絶対パスを指定してください。

SDK は nghttp2、OpenSSL と libcurl を `proxy_guard_native.so` に静的にリンクします。ルーターには引き続き信頼済み証明書を提供する `ca-bundle` が必要です。システムライブラリを更新しても内蔵ライブラリは更新されません。上流の修正を反映するには、対象のバージョン、ハッシュ値、ライセンス情報を更新し、Proxy Guard を再ビルドしてアップグレードしてください。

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
