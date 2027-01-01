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
| PassWall | `YYYY-MM-DD HH:MM:SS: message` | 再起動、ルール変更、起動完了を示す中国語のメッセージ。旧版の表現にも対応します。 |
| PassWall2 | `YYYY-MM-DD HH:MM:SS: message` | 再起動、ルール変更、起動完了のメッセージ。英語、簡体字・繁体字中国語、ロシア語、ペルシャ語に対応します。 |
| OpenClash | `YYYY-MM-DD HH:MM:SS [level] message` | 起動、停止、再起動、起動失敗、ファイアウォールのルール再読み込みを示す英語のメッセージ。 |
| Nikki | `[YYYY-MM-DD HH:MM:SS] [component] message` | App、Core、Proxy、Profile の英語メッセージ。起動、起動待ち、停止、設定エラー、TUN のタイムアウトなど。 |
| HomeProxy | `YYYY-MM-DD HH:MM:SS [DAEMON] message` | サービスの再読み込み、停止、設定エラーの英語メッセージと、バージョン番号を含む sing-box の起動完了メッセージ。 |

再起動を検出できない場合はログのパス、時刻、メッセージ形式を確認してください。派生版や翻訳で文言が異なる場合や、ポーリングの合間の短い中断を検出できない場合があります。

<details>
<summary>タイムスタンプと読み取り制限</summary>

時刻はルーターのローカルタイムゾーンで解釈し、スケジュールの固定 UTC オフセットには依存しません。1 回に最大 64 KiB を読み、CRLF、分割書き込み、切り詰め、ローテーションに対応します。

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
