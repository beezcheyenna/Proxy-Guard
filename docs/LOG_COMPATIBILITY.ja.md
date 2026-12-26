# 実行ログの互換性

[English](LOG_COMPATIBILITY.md) · [简体中文](LOG_COMPATIBILITY.zh-CN.md) · [日本語](LOG_COMPATIBILITY.ja.md) · [Русский](LOG_COMPATIBILITY.ru.md) · [فارسی](LOG_COMPATIBILITY.fa.md)

ログ監視にはクライアントのサービス監視が必要です。LuCI の表示言語にかかわらず、クライアント自身のログを読み取ります。ログのイベントによる遮断は保護モードでのみ行われます。

## 保護を開始する条件と復旧

再起動、停止、起動失敗、転送ルールの変更は遮断の契機になります。通常のダウンロード、更新、補助ノードのエラーだけでメインプロキシの停止とは判断しません。

再起動後は今回の起動完了メッセージを確認します。通信の再開には必要なサービスの復帰と新しいプロキシ検査の成功も必要です。ルール読み込みの通知だけでは解除されません。

**ログの欠落を検出した場合**は、起動完了メッセージがなくても必要なサービス、SOCKS 待受、転送ルールを確認してから接続検査を再開できます。欠落だけでは遮断は解除されません。遮断が続く場合は、概要の「現在の動作状況」と「通信再開に必要な条件」を確認してください。

[トラブルシューティングと復旧](RECOVERY.ja.md) · [テストマトリクス](TEST-MATRIX.ja.md)

## 対応するログ形式

| クライアント | ログ形式 | 認識できるメッセージ |
| --- | --- | --- |
| PassWall | `YYYY-MM-DD HH:MM:SS: message` | 中国語の固定ライフサイクルメッセージと旧識別子。 |
| PassWall2 | `YYYY-MM-DD HH:MM:SS: message` | 英語、簡体字中国語、繁体字中国語、ロシア語、ペルシャ語のライフサイクルメッセージ。 |
| OpenClash | `YYYY-MM-DD HH:MM:SS [level] message` | 確認済みの英語ライフサイクル識別子と動的なファイアウォール再読み込みメッセージ。 |
| Nikki | `[YYYY-MM-DD HH:MM:SS] [component] message` | 確認済みの英語 App/Core/Proxy/Profile 識別子と遅延開始メッセージ。 |
| HomeProxy | `YYYY-MM-DD HH:MM:SS [DAEMON] message` | 確認済みの英語ライフサイクル識別子と、バージョンを含む sing-box の起動完了メッセージ。 |

再起動を検知できない場合は、ログのパス、時刻、メッセージ形式を確認してください。派生版や翻訳によって文言が変わることがあります。ポーリングの合間の短い中断は検知できない場合があります。

<details>
<summary>タイムスタンプと読み取り制限</summary>

タイムスタンプはルーターのローカルタイムゾーンで解釈します。スケジュールの固定 UTC オフセットとは独立です。待ち時間には単調時計を使います。1 回最大 64 KiB を読み、CRLF、未完の行、切り詰め、ローテーションに対応します。不明な形式、無効・未来の時刻、欠けたログを確認してください。書き込まれる前の削除イベントやサンプル間の短時間の変化は見えない場合があります。

</details>

<details>
<summary>上流のバージョンと開発者向け資料</summary>

- [PassWall — 5e2bbfa8](https://github.com/Openwrt-Passwall/openwrt-passwall/tree/5e2bbfa8e6a32f7e54a7fe29891a28fb05439e52)
- [PassWall2 — 896c586a](https://github.com/Openwrt-Passwall/openwrt-passwall2/tree/896c586a27c9a7c0b9e3d75b631965dea86b9945)
- [OpenClash — e553e82e](https://github.com/vernesong/OpenClash/tree/e553e82e01c697aefbe1555261a503f425e00ccd)
- [Nikki — 78e1a751](https://github.com/nikkinikki-org/OpenWrt-nikki/tree/78e1a751d55ed0762811f054ee699049473da7b8)
- [HomeProxy — fadaa676](https://github.com/immortalwrt/homeproxy/tree/fadaa676104f59ff6ace480a780a258d846d0aec)

PassWall / PassWall2 `26.11.3-1` · [PassWall 0b969d5a](https://github.com/Openwrt-Passwall/openwrt-passwall/tree/0b969d5a49743a9725c8dc283b01753c5217dd0d) · [PassWall2 176e27cb](https://github.com/Openwrt-Passwall/openwrt-passwall2/tree/176e27cb8d9852ce9b30d2e180810b544d8fc9dc)

HomeProxy のログパターンはリビジョン `fadaa676` に基づきます。検証したクライアントのバージョンは[テストマトリクス](TEST-MATRIX.ja.md)を参照してください。

上流のログメッセージには元のライセンスが適用されます。[第三者通知](THIRD_PARTY_NOTICES.ja.md)を参照してください。

</details>
