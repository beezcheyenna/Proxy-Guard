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

[ポート設定](USER-GUIDE.ja.md#ports) · [互換性テストマトリクス](TEST-MATRIX.ja.md#clients)

| プロキシクライアント | 転送モード | 確認事項 |
| --- | --- | --- |
| PassWall | TCP REDIRECT + UDP TPROXY、または TCP/UDP TPROXY | PassWall で使用中のノードのローカル SOCKS 待受を確認し、ルーター側のポートを指定します。IPv6 をプロキシ経由にする場合はクライアントで IPv6 TPROXY を有効にします。ルーティングされる IPv6 は別に確認します。 |
| PassWall2 | TCP/UDP TPROXY | ノードを切り替えたら SOCKS 待受と TCP・UDP の転送ルールを再確認します。他の転送モードは使用環境で検証してください。 [プロセス終了テスト](TEST-MATRIX.ja.md#recovery) |
| OpenClash | REDIRECT + TPROXY、または TUN | 設定済みの SOCKS 認証は有効のままにします。認証が失敗したら選択したクライアントと検出ポートを確認して再試行します。IPv6 の UDP をプロキシ経由にする場合はクライアント側で有効にします。 [プロセス終了テスト](TEST-MATRIX.ja.md#recovery) |
| Nikki | REDIRECT + TPROXY または TUN | SOCKS 認証を維持します。TUN では IPv4 と IPv6 の実際の LAN 入口を確認します。 [TUN テスト](TEST-MATRIX.ja.md#nikki) |
| HomeProxy | REDIRECT + TPROXY、または system TUN | 動作中の sing-box の転送モードと `routing_port` の宛先ポートを確認します。一覧にないポートは直接接続になることがあります。IPv6 の UDP は使用中のファームウェアで個別に確認してください。 [2.0.1 r2 と 2.0.2 r1 の検証経路](TEST-MATRIX.ja.md#paths) |

<a id="passwall--passwall2"></a>

### PassWall と PassWall2 のノード切り替え

「Proxy Guard を有効にする」にチェックを入れ、「保護モード」を選びます。**障害時の保護と復旧** で **プロキシクライアントのサービスを監視** を有効にし、自動検出結果を確認するかクライアントを指定します。ログ監視は任意です。

対応する nftables 構成では、ノード切り替え時に新しい転送ルールとプロキシの接続を確認するまで、プロキシを経由する必要のある通信を遮断します。

切り替え中にプロキシの障害が確認された場合は、通常は直接接続するインターネット通信も遮断します。スケジュールや API による遮断が有効な間も同様です。

<a id="passwall-reload"></a>

### PassWall のルール再読み込み

PassWall の「再読み込み時の漏えい防止」（`reload_blackhole`）は有効のまま使えます。この設定がない旧版のルールにも対応しています。転送先へのジャンプが変わらなくても、Proxy Guard はジャンプ先のチェーンを確認します。パケットを破棄する設定のままの場合や、チェーンが空または不完全な場合は、プロキシ経由の通信を引き続き遮断します。

PassWall の再起動や再読み込み後は、有効な転送ルールとプロキシ接続を再検証します。検証に成功し、ほかの遮断理由も解消すると、自動的に接続が復旧します。[PassWall の再読み込みテスト](TEST-MATRIX.ja.md#passwall)

<a id="client-identity"></a>

### クライアントの識別

サービス監視ではプロセスの実行ユーザーと実際の実行ファイルを確認します。独自のコアを root 以外で実行している場合や、グループまたはほかのユーザーが実行ファイルに書き込める場合は、コアを識別できないことがあります。旧版の PassWall が DNS にポート `15353` を使う場合は、既定のアクセス制御ルールに属するプロセスがそのポートを待ち受けている必要があります。

OpenClash の設定ファイルが 8 MiB を超える場合やリスナー情報が不正な場合は、自動検出に失敗します。有効な設定と SOCKS または mixed ポートを確認してください。[検出時のトラブルシューティング](RECOVERY.ja.md#client-checks)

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
