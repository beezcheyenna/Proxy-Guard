# Proxy Guard

[English](../README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Русский](README.ru.md) · [فارسی](README.fa.md)

**プロキシ障害時に、保護対象端末の意図しない直接接続を防ぎます。**

**対応プロキシクライアント：** PassWall · PassWall2 · OpenClash · Nikki · HomeProxy。対応状況はクライアントのバージョンと転送モードによって異なります。[互換性ガイド](COMPATIBILITY.ja.md)

Proxy Guard は OpenWrt と iStoreOS 向けの LuCI アプリです。保護を有効にすると、プロキシ障害を確認した時点で選択した端末のインターネット通信を遮断し、復旧確認に成功すると再開します。ルーターを通る IPv4・IPv6 の TCP・UDP 通信が対象で、確立済みの接続も含みます。

<a id="guide-editions"></a>

## バージョン 1.0.1

ファームウェアに合うパッケージを選びます。opkg には IPK（`1.0.1-1`）、apk には APK（`1.0.1-r1`）を使用します。[GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases/tag/v1.0.1) · [インストールガイド](USAGE.ja.md) · [更新履歴](CHANGELOG.ja.md)

公式 HTTPS モードでは通信許可の更新を早めに始めます。概要の「新しい通信許可を待っています」は、プロキシのチェックが成功し、ファイアウォールの許可を待っていることを示します。

<a id="guide-setup"></a>

## インストールと初期設定

1. インストールガイドに従い、ファームウェアに合うパッケージを選びます。APK は同じリリースで提供される公開鍵を先に登録します。
2. LuCI の **サービス → プロキシ接続保護** を開きます。ウィザードでクライアント、SOCKS ポート、入口インターフェース、アドレス範囲、ローカル通信の例外を確認します。最初は **監視のみ** を選び、**保存して適用** で設定を確定してから、端末 1 台の通信経路を確認してください。
3. 保護モードに切り替えて **保存して適用** を押します。自己診断後、30 秒以内に設定を確定します。ルールの確認が済むまで確定ボタンは無効で、カウントダウンは続きます。確定しなかった設定は自動で元に戻ります。

初回インストール時は保護、スケジュールによる遮断、出口 IPv4 の照合、LAN 制御 API が無効です。**保存**は変更の一時保存で、**保存して適用**で反映されます。

## 主な機能

- **プロキシ保護。** 起動時、指定時間帯、またはプロキシ障害を確認したときにインターネット接続を遮断します。時間帯の終了時に確認結果が有効で、ほかの遮断理由も解消していれば、接続を再開できます。
- **接続確認。** 既定は公式 HTTPS です。外部サイトの HTTPS への切り替えと、出口 IPv4 の確認もできます。
- **状態と復旧。** 遮断理由やイベントログを確認し、現在のプロキシ設定をテストできます。新規インストール時のリソース使用量表示は無効です。
- **LAN 制御 API。** 状態の確認や時間指定の遮断に使えます。LuCI で UUID を再発行できます。 [API の使い方](USAGE.ja.md#local-api)

<a href="images/luci-overview-ja.png"><img src="images/luci-overview-ja.png" alt="接続状態、基本設定、ログ、保存ボタンを含む LuCI の概要全体" width="640"></a>

<a id="guide-requirements"></a>
<a id="guide-scope"></a>

## 互換性と保護範囲

LuCI と firewall4/nftables が必要です。対象はルーターを実際に通る通信です。たとえば同じサブネット内で NAT を使わない場合、戻りの通信がルーターを経由しないことがあります。設定した LAN、DNS、管理アクセスの例外は維持されます。転送モードとフローオフロードの制限は[互換性ガイド](COMPATIBILITY.ja.md)を参照してください。

<a id="guide-docs"></a>

## ドキュメント

[ユーザーガイド](USER-GUIDE.ja.md) · [インストールと削除](USAGE.ja.md) · [トラブルシューティングと復旧](RECOVERY.ja.md) · [ソースからのビルド](BUILDING.ja.md) · [プライバシー](PRIVACY.ja.md) · [PGHB ハートビートと診断](PGHB.ja.md)

[MIT ライセンス](../LICENSE) · [第三者ソフトウェアの表示](THIRD_PARTY_NOTICES.ja.md) · [免責事項](DISCLAIMER.ja.md) · [貢献方法](CONTRIBUTING.ja.md)

[Proxy Guard 0.3 アーカイブ](../archive/0.3/README.md)
