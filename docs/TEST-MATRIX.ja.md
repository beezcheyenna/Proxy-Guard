# 互換性テストマトリクス

[English](TEST-MATRIX.md) · [简体中文](TEST-MATRIX.zh-CN.md) · [日本語](TEST-MATRIX.ja.md) · [Русский](TEST-MATRIX.ru.md) · [فارسی](TEST-MATRIX.fa.md)

以下は `x86_64` 仮想マシンでの検証結果です。ハードウェア、ファームウェア、ネットワーク構成によって動作が異なる場合があります。

<a id="検証した環境"></a>

## 検証済みファームウェア

- **IPK** — OpenWrt 24.10.8 · ImmortalWrt 24.10.7 · iStoreOS 24.10.8-2026073111
- **APK** — OpenWrt 25.12.6 · ImmortalWrt 25.12.2 · iStoreOS 25.12.6-2026112721

## クライアント、コア、転送モード

以下の構成で Proxy Guard `2.0.0-7`（IPK）と `2.0.0-r7`（APK）を使用し、障害時の遮断と復旧を確認しました。

| クライアント版 | コア | モード |
| --- | --- | --- |
| PassWall 26.12.13-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP REDIRECT + UDP TPROXY · TCP/UDP TPROXY |
| PassWall2 26.12.1-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP/UDP TPROXY |
| OpenClash 0.48.002 | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| Nikki LuCI 1.27.0-r1 / Nikki 2026.12.12-r1 | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| HomeProxy `1790927939~fadaa67` | sing-box 1.14.10 | REDIRECT + TPROXY · system TUN |

<a id="追加コアと補足試験"></a>

## その他のプロキシコア

過去の検証 · PassWall · ImmortalWrt 24.10.6 / 25.12.2

| コア | バージョン | 確認範囲と制限 |
| --- | --- | --- |
| Hysteria2 | 2.13.0 | 遮断と復旧を確認済み。 |
| Shadowsocks-Rust | 1.25.0 | 遮断と復旧を確認済み。IPv6 のプロキシ経由は個別に確認してください。 |
| NaiveProxy | 154.0.8037.49-r5 / ImmortalWrt 25: 154.0.8037.49.5-r1 | HTTPS と QUIC は確認済み。汎用 UDP 中継には非対応です。 |
| sing-box ShadowTLS v3 → ShadowTLS | sing-box 1.14.4 / shadow-tls 0.2.25 | TCP のプロキシ経由、遮断、復旧を確認済み。UDP は個別に確認してください。 |

<a id="制限"></a>

## 既知の制限

- 直接接続も遮断される場合があります。REDIRECT では IPv6 がプロキシを経由するか個別に確認してください。
- PassWall では IPv6 TPROXY を確認してください。IPv6 UDP は OpenClash で有効にし、HomeProxy では使用中のファームウェアで確認してください。
- ネイティブの ShadowTLS クライアント 0.2.25 のエンドツーエンド検証は未完了です。

[互換性と制限](COMPATIBILITY.ja.md) · [保護の動作確認](GUIDED-SETUP.ja.md#verify) · [実行ログの互換性](LOG_COMPATIBILITY.ja.md)
