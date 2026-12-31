# 互換性テストマトリクス

[English](TEST-MATRIX.md) · [简体中文](TEST-MATRIX.zh-CN.md) · [日本語](TEST-MATRIX.ja.md) · [Русский](TEST-MATRIX.ru.md) · [فارسی](TEST-MATRIX.fa.md)

<a id="r23"></a>

## ファームウェアとプロキシクライアント · 2.0.2

下表の組み合わせを `x86_64` 仮想マシンと IPK `2.0.2-23` で検証しました。対象は新規インストール、`2.0.2 r22` から `r23` へのアップグレード、プロキシプロセス終了後のインターネット接続の遮断と復旧です。このバージョンでは APK、ほかのアーキテクチャ、実機ルーターは未検証です。

| クライアント | OpenWrt 24.10.8 | iStoreOS 24.10.8 (2026073111) |
| --- | --- | --- |
| PassWall | Xray · sing-box · Hysteria · NaiveProxy | Xray · sslocal |
| PassWall2 | Xray · sing-box | Xray |
| HomeProxy | sing-box | sing-box |
| Nikki | Mihomo | Mihomo |
| OpenClash | Clash Meta | Clash Meta |

<a id="検証した環境"></a>

## ファームウェアとアーキテクチャ · 2.0.1

以下の 6 種類のファームウェアで、`x86_64` 仮想マシンへの新規インストールと LuCI の 5 言語の画面レイアウトを確認しました。画面の修正後、OpenWrt 25.12.6（Bootstrap）と iStoreOS 24.10.8（Argon）で該当する操作を再確認しました。

- **IPK** `2.0.1-2` — OpenWrt 24.10.8 · ImmortalWrt 24.10.7 · iStoreOS 24.10.8-2026073111
- **APK** `2.0.1-r2` — OpenWrt 25.12.6 · ImmortalWrt 25.12.2 · iStoreOS 25.12.6-2026112721
- **アップグレード** — OpenWrt 24.10.8 と 25.12.6 では、`2.0.0 r10 → 2.0.1 r1` と `2.0.1 r1 → 2.0.1 r2` のどちらでも確定済みの設定が保持されました。
- **HTTPS** — ローカルの模擬サーバーで PGHB のハートビート、詳細診断、証明書の検証、タイムアウト処理を確認しました。公開 PGHB サービスには接続していません。
- **ARM64** — 汎用版と Cortex-A53、A72、A76 向けパッケージでは、ネイティブモジュールの TLS ネゴシエーションのみを確認しました。

<a id="クライアントコア転送モード"></a>

## クライアント、コア、転送モード · 2.0.0

以下の構成では、`x86_64` 上の Proxy Guard 2.0.0 r7 で障害時の遮断と復旧を確認しました。2.0.0 r10 では 5 種類のクライアントで一部の障害・復旧シナリオを再検証しました。

| クライアント版 | コア | モード |
| --- | --- | --- |
| PassWall 26.12.13-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP REDIRECT + UDP TPROXY · TCP/UDP TPROXY |
| PassWall2 26.12.1-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP/UDP TPROXY |
| OpenClash 0.48.002 | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| Nikki LuCI 1.27.0-r1 / Nikki 2026.12.12-r1 | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| HomeProxy `1790927939~fadaa67` | sing-box 1.14.10 | REDIRECT + TPROXY · system TUN |

<a id="追加コアと補足試験"></a>

### その他のプロキシコア

過去の検証 · PassWall · ImmortalWrt 24.10.6 / 25.12.2

| コア | バージョン | 確認範囲と制限 |
| --- | --- | --- |
| Hysteria2 | 2.13.0 | 遮断と復旧を確認済み。 |
| Shadowsocks-Rust | 1.25.0 | 遮断と復旧を確認済み。IPv6 のプロキシ経由は個別に確認してください。 |
| NaiveProxy | 154.0.8037.49-r5 / ImmortalWrt 25: 154.0.8037.49.5-r1 | HTTPS と QUIC は確認済み。汎用 UDP 中継には非対応です。 |
| sing-box ShadowTLS v3 → ShadowTLS | sing-box 1.14.4 / shadow-tls 0.2.25 | TCP のプロキシ経由、遮断、復旧を確認済み。UDP は個別に確認してください。 |

<a id="制限"></a>

## 検証範囲と制限

- 直接接続も遮断される場合があります。REDIRECT では IPv6 がプロキシを経由するか個別に確認してください。
- PassWall では IPv6 TPROXY を確認してください。IPv6 UDP は OpenClash で有効にし、HomeProxy では使用中のファームウェアで確認してください。
- ネイティブの ShadowTLS クライアント 0.2.25 のエンドツーエンド検証は未完了です。

[互換性と制限](COMPATIBILITY.ja.md) · [保護の動作確認](GUIDED-SETUP.ja.md#verify) · [実行ログの互換性](LOG_COMPATIBILITY.ja.md)
