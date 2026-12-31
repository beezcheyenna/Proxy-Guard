# Proxy Guard

[English](../README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Русский](README.ru.md) · [فارسی](README.fa.md)

**プロキシ障害時に、保護対象端末の意図しない直接接続を防ぎます。**

Proxy Guard は OpenWrt、ImmortalWrt、iStoreOS 向けの LuCI キルスイッチです。

通常はプロキシクライアントの既存のルールに従って通信を振り分けます。保護モードでプロキシの障害を確認すると、**通常は直接接続する通信も含めて**、対象アドレスのインターネット通信を双方向に遮断します。LAN、DNS、管理用の通信は設定した例外に従って許可します。

復旧確認に合格し、ほかの遮断理由がすべて解消すると、自動的に通信を再開します。

**対応プロキシクライアント：** PassWall · PassWall2 · OpenClash · Nikki · HomeProxy

[インストール](USAGE.ja.md) · [クイック設定](GUIDED-SETUP.ja.md) · [互換性](COMPATIBILITY.ja.md) · [トラブルシューティング](RECOVERY.ja.md)

<a id="guide-editions"></a>

## バージョン 2.0.2

opkg では IPK（`2.0.2-23`）、apk では APK（`2.0.2-r23`）を使用します。

[GitHub リリース](https://github.com/beezcheyenna/Proxy-Guard/releases) · [更新履歴](CHANGELOG.ja.md) · [更新時の注意点](USAGE.ja.md#upgrade)

<a id="guide-setup"></a>

## インストールと初期設定

初期状態では無効です。LuCI の「プロキシ接続保護」で「Proxy Guard を有効にする」にチェックを入れます。まず「監視のみ」で対象端末とプロキシ接続を確認してから「保護モード」に切り替えます。

有効にした状態で「保存して適用」を押します。自己診断に合格したら、30 秒以内に通信状態を確認して「新しい設定を維持」を押してください。期限を過ぎると元の設定に戻ります。無効にして適用する場合は確認不要です。

[保護の動作確認](GUIDED-SETUP.ja.md#verify)

## 主な機能

- **プロキシ保護。** 起動時、指定時間帯、またはプロキシ障害を確認したときにインターネット接続を遮断します。
- **接続確認。** 既定は公式 HTTPS です。外部サイトの HTTPS への切り替えと、出口 IPv4 の確認もできます。
- **状態と復旧。** 遮断理由やイベントログを確認できます。適用前にフォームのプロキシ設定をテストできます。
- **LAN 制御 API。** 状態の確認と診断ができます。保護モードでは時間を指定した遮断の開始と解除もできます。 [API の使い方](API.ja.md)

<a href="images/luci-overview-ja.png"><img src="images/luci-overview-ja.png" alt="LuCI のプロキシ接続保護の概要。インターネットのアクセス状態、基本設定、イベントログを表示" width="640"></a>

<a id="guide-requirements"></a>
<a id="guide-scope"></a>

## 互換性と保護範囲

LuCI と firewall4/nftables が必要です。保護対象はこのルーターを通る IPv4・IPv6 の新規および既存の TCP・UDP 接続です。このルーターを経由しない通信は遮断できません。

[保護モードの前提条件](COMPATIBILITY.ja.md#requirements) · [PassWall と PassWall2 のノード切り替え](COMPATIBILITY.ja.md#passwall--passwall2)

<a id="guide-docs"></a>

## ドキュメント

[ユーザーガイド](USER-GUIDE.ja.md) · [ソースからのビルド](BUILDING.ja.md) · [プライバシー](PRIVACY.ja.md) · [PGHB ハートビートと診断](PGHB.ja.md) · [テストマトリクス](TEST-MATRIX.ja.md)

[MIT ライセンス](../LICENSE) · [第三者ソフトウェアの表示](THIRD_PARTY_NOTICES.ja.md) · [免責事項](DISCLAIMER.ja.md) · [貢献方法](CONTRIBUTING.ja.md)
