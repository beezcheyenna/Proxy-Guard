# 互換性と制限

[English](COMPATIBILITY.md) · [简体中文](COMPATIBILITY.zh-CN.md) · [日本語](COMPATIBILITY.ja.md) · [Русский](COMPATIBILITY.ru.md) · [فارسی](COMPATIBILITY.fa.md)

LuCI、firewall4、nftables が必要です。OpenWrt 24 は IPK、25.12 は APK を使います。iStoreOS と ImmortalWrt は各ファームウェアのパッケージ管理とカーネル依存関係に合わせてください。

[どのパッケージを選ぶか](USAGE.ja.md#choose-package)

<a id="requirements"></a>

## 保護モードの前提条件

次の場合、保護設定を確定できません。

- UCI でソフトウェアまたはハードウェアのフローオフロードが有効、または nft flowtable が稼働中。
- `bridge-nf-call-iptables` または `bridge-nf-call-ip6tables` がスイッチングのみの通信を IP ファイアウォールに転送。
- 入口デバイス、カーネル機能、ブリッジ状態、適用したルールのいずれかを検証できない場合。

<a id="clients"></a>

## クライアント別の設定確認

複数のクライアントがある場合は、ウィザードで対象端末の通信を処理するものを選びます。「接続確認用の SOCKS5 ポート」と実際の待受ポートが一致するか確認します。手動で指定するには「プロキシと DNS のポートを自動検出」をオフにし、プロキシと DNS のポート一覧も確認してください。

[ポート設定](USER-GUIDE.ja.md#ports) · [互換性テストマトリクス](TEST-MATRIX.ja.md)

| プロキシクライアント | 転送モード | 確認事項 |
| --- | --- | --- |
| PassWall | TCP REDIRECT + UDP TPROXY、または TCP/UDP TPROXY | PassWall で使用中のノードのローカル SOCKS 待受を確認し、ルーター側のポートを指定します。IPv6 をプロキシ経由にする場合はクライアントで IPv6 TPROXY を有効にします。ルーティングされる IPv6 は別に確認します。 |
| PassWall2 | TCP/UDP TPROXY | ノードを切り替えたら SOCKS 待受と TCP・UDP の転送ルールを再確認します。他の転送モードは使用環境で検証してください。 |
| OpenClash | REDIRECT + TPROXY、または TUN | 設定済みの SOCKS 認証は有効のままにします。認証が失敗したら選択したクライアントと検出ポートを確認して再試行します。IPv6 の UDP をプロキシ経由にする場合はクライアント側で有効にします。 |
| Nikki | REDIRECT + TPROXY または TUN | SOCKS 認証を維持します。TUN では IPv4 と IPv6 の実際の LAN 入口を確認します。 |
| HomeProxy | REDIRECT + TPROXY、または system TUN | 実行中の sing-box の転送モードを確認します。IPv6 UDP が必要な場合はこのファームウェアで TCP とは別に確認します。 |

<a id="passwall--passwall2"></a>

### PassWall と PassWall2 のノード切り替え

「Proxy Guard を有効にする」にチェックを入れ、「保護モード」を選びます。**障害時の保護と復旧** で **プロキシクライアントのサービスを監視** を有効にし、自動検出結果を確認するかクライアントを指定します。ログ監視は任意です。

対応する nftables 構成では、ノード切り替え時に新しい転送ルールとプロキシの接続を確認するまで、プロキシを経由する必要のある通信を遮断します。

切り替え中にプロキシの障害が確認された場合は、通常は直接接続するインターネット通信も遮断します。スケジュールや API による遮断が有効な間も同様です。

<a id="routes"></a>

<a id="通信はこのルーターを通るか"></a>

## 通信経路と別ゲートウェイ

このルーターを通る通信だけが対象です。VPN、複数ブリッジ、ハードウェア高速化を使用する場合は IPv4 と IPv6 の往復経路を確認してください。

**同一サブネットの別ゲートウェイに設置（NAT なし）。** 要求は別ゲートウェイを通りますが、メインルーターが点線のように端末へ直接返信する場合があります。Proxy Guard はその返信を遮断できません。

```mermaid
flowchart LR
    A["パソコン"] --> B["別のゲートウェイ · Proxy Guard"] --> C["メインルーター"] <--> D["インターネット"]
    C -.-> A
```

## UDP と IPv6

検出に成功しても、転送はプロキシコアの動作に左右されます。NaiveProxy は UDP を中継しません。IPv4 専用の待受だけでは IPv6 のプロキシ経由を確認できません。

IPv6 の UDP 経路は、TCP 接続や SOCKS のハンドシェイクとは別に確認してください。

## 表示言語

LuCI のプラグインは英語、簡体字中国語、日本語、ロシア語、ペルシア語に対応します。[ログの互換性](LOG_COMPATIBILITY.ja.md)

[保護の動作確認](GUIDED-SETUP.ja.md#verify) · [トラブルシューティングと復旧](RECOVERY.ja.md)
