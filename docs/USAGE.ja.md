# インストールと使用

[English](USAGE.md) · [简体中文](USAGE.zh-CN.md) · [日本語](USAGE.ja.md) · [Русский](USAGE.ru.md) · [فارسی](USAGE.fa.md)

[クイック設定](GUIDED-SETUP.ja.md) · [トラブルシューティング](RECOVERY.ja.md) · [ソースからビルド](BUILDING.ja.md)

<a id="choose-package"></a>

## どのパッケージを選ぶか

ファームウェアとパッケージのアーキテクチャ名が一致するものを選びます。opkg には IPK、apk には APK を使用し、依存パッケージは対応するフィードから導入してください。

## ダウンロードと照合

[GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases)

同じリリースからパッケージと `SHA256SUMS` を取得します。APK には `proxy-guard-local.pem` も必要です。

以下は 2.0.0 の `x86_64` パッケージを使った例です。`PG_PACKAGE` とインストールコマンドには、ダウンロードしたファイル名を指定してください。

```sh
PG_PACKAGE=luci-app-proxy-guard_2.0.0-8_x86_64.ipk
# PG_PACKAGE=luci-app-proxy-guard-2.0.0-r8_x86_64.apk
awk -v f="$PG_PACKAGE" '$2 == f { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS > SHA256SUMS.selected &&
sha256sum -c SHA256SUMS.selected
```

選択したファイルに `OK` と表示されることを確認します。`shasum -a 256 "$PG_PACKAGE"` を使う場合は、ハッシュ全体を `SHA256SUMS` の該当行と照合します。

SHA256 でファイルと一覧の一致を確認します。配布元の本人性は別途確認し、信頼できる同一リリースから一覧とパッケージを入手してください。apk 対応機でオフラインインストールする場合は、対応する依存関係を先に用意します。

APK の場合、同じチェックサム一覧で `proxy-guard-local.pem` を検証してから登録します。apk はこの公開鍵で署名を検証します。

```sh
awk '$2 == "proxy-guard-local.pem" { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS > SHA256SUMS.key &&
sha256sum -c SHA256SUMS.key
```

<a id="installation"></a>

<a id="インストールと削除"></a>

## パッケージのインストール

検証済みファイルをルーターの `/tmp` に置き、該当するコマンドを root で実行します。

### IPK (opkg)

```sh
opkg install /tmp/luci-app-proxy-guard_2.0.0-8_x86_64.ipk
```

### APK (apk)

先に公開鍵を登録します。依存パッケージが手元にある場合は `apk --no-network add` でオフラインインストールできます。

```sh
mkdir -p /etc/apk/keys &&
cp /tmp/proxy-guard-local.pem /etc/apk/keys/proxy-guard-local.pem &&
chmod 0644 /etc/apk/keys/proxy-guard-local.pem &&
apk add /tmp/luci-app-proxy-guard-2.0.0-r8_x86_64.apk
```

<a id="guide-setup"></a>

## 初回設定

LuCI の「サービス → プロキシ接続保護」を開き、ウィザードを開始します。

[クイック設定](GUIDED-SETUP.ja.md) · [保護の動作確認](GUIDED-SETUP.ja.md#verify) · [保護モードの前提条件](COMPATIBILITY.ja.md#requirements)

**Proxy Guard のサービスを停止しても、ファイアウォールによる遮断は続くことがあります。** 遮断を解除するには、保護を明示的に無効にするか、[復旧手順](RECOVERY.ja.md)に従ってください。

## アップグレード

更新前に設定をバックアップしてからファームウェアに合うパッケージをインストールします。更新後は LuCI を開き、保存した設定と保護範囲を確認します。

## アンインストール

お使いのパッケージマネージャーに対応する行だけを実行してください。

```sh
opkg remove luci-app-proxy-guard
apk --no-network del luci-app-proxy-guard
```

<a id="test-current-proxy"></a>
<a id="guarded-suspend"></a>
<a id="local-api"></a>
<a id="api-status"></a>
<a id="保護状態を取得する"></a>
<a id="api-diagnostics"></a>
<a id="診断を実行する"></a>
<a id="api-block"></a>
<a id="一時遮断を開始する"></a>
<a id="api-cancel"></a>
<a id="一時遮断を取り消す"></a>
<a id="よくあるエラー"></a>
<a id="test-startup-protection"></a>

[現在のプロキシをテスト](USER-GUIDE.ja.md#test-current-proxy) · [起動時の保護を確認する](GUIDED-SETUP.ja.md#test-startup-protection) · [スリープと復帰](USER-GUIDE.ja.md#guarded-suspend) · [ローカル API](API.ja.md)

[ユーザーガイド](USER-GUIDE.ja.md) · [トラブルシューティングと復旧](RECOVERY.ja.md)
