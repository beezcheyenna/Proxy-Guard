# インストールと使用

[English](USAGE.md) · [简体中文](USAGE.zh-CN.md) · [日本語](USAGE.ja.md) · [Русский](USAGE.ru.md) · [فارسی](USAGE.fa.md)

[クイック設定](GUIDED-SETUP.ja.md) · [トラブルシューティング](RECOVERY.ja.md) · [ソースからビルド](BUILDING.ja.md)

<a id="choose-package"></a>

## どのパッケージを選ぶか

opkg には IPK、apk には APK を使用します。アーキテクチャ名がファームウェアと完全に一致するものを選び、依存パッケージは対応するフィードから導入してください。

**アーキテクチャ名の例**

`x86_64` · `aarch64_generic` · `aarch64_cortex-a53` · `aarch64_cortex-a72` · `aarch64_cortex-a76`

## ダウンロードと照合

[GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases)

同じリリースからパッケージと `SHA256SUMS` を取得します。APK には `proxy-guard-local.pem` も必要です。

`PG_PACKAGE` とインストールコマンドには、ダウンロードしたファイルの名前を指定してください。[検証済みのファームウェアとパッケージ](TEST-MATRIX.ja.md#r8)

```sh
PG_PACKAGE=luci-app-proxy-guard_2.1.0-8_x86_64.ipk
# PG_PACKAGE=luci-app-proxy-guard-2.1.0-r8_x86_64.apk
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
opkg install /tmp/luci-app-proxy-guard_2.1.0-8_x86_64.ipk
```

### APK (apk)

先に公開鍵を登録します。依存パッケージが手元にある場合は `apk --no-network add` でオフラインインストールできます。

```sh
mkdir -p /etc/apk/keys &&
cp /tmp/proxy-guard-local.pem /etc/apk/keys/proxy-guard-local.pem &&
chmod 0644 /etc/apk/keys/proxy-guard-local.pem &&
apk add /tmp/luci-app-proxy-guard-2.1.0-r8_x86_64.apk
```

<a id="guide-setup"></a>

## 初回設定

LuCI の「サービス」または「サービスルール」メニューから「プロキシ接続保護」を開き、ウィザードを開始します。

「Proxy Guard を有効にする」にチェックを入れ、「監視のみ」を選びます。[初期設定](GUIDED-SETUP.ja.md)に沿って保護範囲を指定し、設定を確定します。

[保護の動作確認](GUIDED-SETUP.ja.md#verify) · [保護モードの前提条件](COMPATIBILITY.ja.md#requirements)

**Proxy Guard のサービスを停止しても、ファイアウォールによる遮断は続くことがあります。** 遮断を解除するには、「基本設定」で「Proxy Guard を有効にする」のチェックを外し、「保存して適用」を押してください。LuCI にアクセスできない場合は、[復旧手順](RECOVERY.ja.md)に従ってください。

<a id="upgrade"></a>

## アップグレード

検証した 6 種類の `x86_64` ファームウェアでは、2.0.1 r2 から 2.1.0 r8 に直接更新しても設定が保持されました。事前のアンインストールや 2.0.2 への更新は不要でした。更新中は一時的に新しい接続に失敗することがありますが、検証ではいずれも自動で復旧しました。

OpenWrt 24.10.8 と iStoreOS 24.10.8 の `x86_64` 用 IPK では、2.1.0 r1 と r7 のどちらから r8 に更新してもカスタム設定が保持されました。 [検証済みの更新経路](TEST-MATRIX.ja.md#install)

更新前に、保留中の設定を確定するか、元の設定に戻るまで待ってから、ルーターの設定をバックアップしてください。「UCI 設定の直接編集」の「編集中の内容をダウンロード」で保存したファイルには、未保存の変更や自分で入力した機密情報も含まれます。非表示の値はプレースホルダーのままなので、このファイルだけでは設定を完全に復元できない場合があります。

ファームウェアに合うパッケージをインストールしたら、LuCI で Proxy Guard を開き、保存した設定と保護範囲を確認してください。

- **PassWall** — [再読み込み時の漏えい防止](COMPATIBILITY.ja.md#passwall-reload)は有効のままにできます。再起動や再読み込みの後は、転送ルールとプロキシ接続の検証が完了するまで待ってください。
- **API クライアント** — [`GET /status`](API.ja.md#api-access) が `403 lan_required` を返す場合は、ルーターから呼び出し元への戻り経路を確認してください。すべてのエンドポイントで送信元の条件が共通になりました。
- [PGHB](PGHB.ja.md#validation) による接続確認と出口 IPv4 の検証には TLS 1.3 が必要です。すでに保護中なら「保護モード」のまま「[フォームのプロキシ設定をテスト](USER-GUIDE.ja.md#test-current-proxy)」を選びます。初めて保護を有効にする前に「監視のみ」でテストします。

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
