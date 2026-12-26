# インストールと使用

[English](USAGE.md) · [简体中文](USAGE.zh-CN.md) · [日本語](USAGE.ja.md) · [Русский](USAGE.ru.md) · [فارسی](USAGE.fa.md)

[クイック設定](GUIDED-SETUP.ja.md) · [トラブルシューティング](RECOVERY.ja.md) · [ソースからビルド](BUILDING.ja.md)

<a id="choose-package"></a>

## どのパッケージを選ぶか

opkg には IPK、apk には APK を使用します。アーキテクチャ名がファームウェアと完全に一致するものを選び、依存パッケージは対応するフィードから導入してください。

**対応アーキテクチャ**

`x86_64` · `aarch64_generic` · `aarch64_cortex-a53` · `aarch64_cortex-a72` · `aarch64_cortex-a76`

## ダウンロードと照合

[GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases)

同じリリースからパッケージと `SHA256SUMS` を取得します。APK には `proxy-guard-local.pem` も必要です。

以下は 2.0.1 の `x86_64` パッケージを使った例です。`PG_PACKAGE` とインストールコマンドには、ダウンロードしたファイル名を指定してください。

```sh
PG_PACKAGE=luci-app-proxy-guard_2.0.1-2_x86_64.ipk
# PG_PACKAGE=luci-app-proxy-guard-2.0.1-r2_x86_64.apk
awk -v f="$PG_PACKAGE" '$2 == f { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS > SHA256SUMS.selected &&
sha256sum -c SHA256SUMS.selected
```

選択したファイルに `OK` と表示されることを確認します。`shasum -a 256 "$PG_PACKAGE"` を使う場合は、ハッシュ全体を `SHA256SUMS` の該当行と照合します。

SHA-256 でファイルと一覧の一致を確認できます。配布元の信頼性は別途確認してください。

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
opkg install /tmp/luci-app-proxy-guard_2.0.1-2_x86_64.ipk
```

### APK (apk)

先に公開鍵を登録します。依存パッケージが手元にある場合は `apk --no-network add` でオフラインインストールできます。

```sh
mkdir -p /etc/apk/keys &&
cp /tmp/proxy-guard-local.pem /etc/apk/keys/proxy-guard-local.pem &&
chmod 0644 /etc/apk/keys/proxy-guard-local.pem &&
apk add /tmp/luci-app-proxy-guard-2.0.1-r2_x86_64.apk
```

<a id="guide-setup"></a>

## 初回設定

LuCI の「サービス」または「サービスルール」メニューから「プロキシ接続保護」を開き、ウィザードを開始します。

ウィザードで「Proxy Guard を有効にする」にチェックを入れ、「監視のみ」を選んで「保存して適用」を押します。検証に合格したら、対象端末でインターネット接続を確認します。意図どおりなら 30 秒以内に「新しい設定を維持」を押します。意図せずインターネット接続が遮断された場合は、「今すぐ元の設定に戻す」を押すか、カウントダウンが終わって自動的に元の設定に戻るまで待ちます。

遮断を有効にする前に、「フォームのプロキシ設定をテスト」で画面に入力した設定を確認します。テスト画面の「公式 HTTPS の詳細診断を実行」では、ルーターに適用済みの設定を使います。どちらを実行しても遮断は解除されません。

[クイック設定](GUIDED-SETUP.ja.md) · [保護の動作確認](GUIDED-SETUP.ja.md#verify) · [保護モードの前提条件](COMPATIBILITY.ja.md#requirements)

**Proxy Guard のサービスを停止しても、ファイアウォールによる遮断は続くことがあります。** 遮断を解除するには、「基本設定」で「Proxy Guard を有効にする」のチェックを外し、「保存して適用」を押してください。LuCI にアクセスできない場合は、[復旧手順](RECOVERY.ja.md)に従ってください。

<a id="upgrade"></a>

## アップグレード

更新前に、保留中の設定を確定するか、元の設定に戻るまで待ってから、ルーターの設定をバックアップしてください。「UCI 設定の直接編集」の「編集中の内容をダウンロード」で保存したファイルには、未保存の変更や自分で入力した機密情報も含まれます。非表示の値はプレースホルダーのままなので、このファイルだけでは設定を完全に復元できない場合があります。

ファームウェアに合うパッケージをインストールしたら、LuCI で Proxy Guard を開き、保存した設定と保護範囲を確認してください。

接続確認や出口 IPv4 の検証に [PGHB](PGHB.ja.md) を使う場合は、更新後に「監視のみ」で[プロキシをテスト](USER-GUIDE.ja.md#test-current-proxy)し、公式ハートビートの成功を確認してから「保護モード」に切り替えてください。2.0.1 r2 の公式 PGHB 検査では TLS 1.3 と `X25519MLKEM768` が必須です。検査が連続して失敗すると通信が遮断されることがあります。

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

[フォームのプロキシ設定をテスト](USER-GUIDE.ja.md#test-current-proxy) · [起動時の保護を確認する](GUIDED-SETUP.ja.md#test-startup-protection) · [スリープと復帰](USER-GUIDE.ja.md#guarded-suspend) · [ローカル API](API.ja.md)

[ユーザーガイド](USER-GUIDE.ja.md) · [トラブルシューティングと復旧](RECOVERY.ja.md)
