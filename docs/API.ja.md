# ローカル API

[English](API.md) · [简体中文](API.zh-CN.md) · [日本語](API.ja.md) · [Русский](API.ru.md) · [فارسی](API.fa.md)

<a id="local-api"></a>

LAN 制御 API で状態の取得と診断ができます。一時遮断の開始と解除には保護モードも必要です。LuCI だけを使う場合は API を無効のままにしてください。

**ベース URL**  `https://router.example/cgi-bin/proxy-guard-api`

| メソッド | パス | 用途 |
| --- | --- | --- |
| GET | [`/status`](#api-status) | 保護状態を取得 |
| GET | [`/diagnostics`](#api-diagnostics) | 一度だけ診断 |
| POST | [`/block`](#api-block) | 一時遮断を開始 |
| POST | [`/cancel`](#api-cancel) | 一時遮断を取り消す |

<a id="api-access"></a>

## ルーターへの接続

**`GET /status` を含むすべてのエンドポイントで、HTTPS と現在有効な API UUID が必要です。** ルーター自身のループバック（`127.0.0.1` または `::1`）、またはファイアウォールゾーン `lan` のインターフェースから直接応答できる端末に限りアクセスできます。戻り経路に別のゲートウェイが必要な場合は `403 lan_required` が返ります。ルーティングされた VLAN や VPN からの接続も対象になることがあります。

ルーターの管理用証明書に記載されたホスト名を使用してください。プライベート CA や自己署名証明書を使う場合は、curl の `--cacert` で信頼する CA または証明書を指定します。

LuCI の「LAN 制御 API」タブで「LAN 制御 API を有効にする」にチェックを入れ、「保存して適用」を選びます。確認画面が表示されたら設定を確定してください。「API UUID」の横にある「UUID をコピー」を選び、各リクエストに `Authorization: Bearer YOUR_UUID` を付けます。

UUID を変更するには、LuCI で「UUID を再発行」を選び、確認画面で再発行を確定します。旧 UUID はすぐに無効になります。実行中の一時遮断の期限は変わりません。新しい UUID で期限前に取り消すこともできます。

API を無効にして設定を適用すると、UUID は直ちに無効になり、設定を元に戻しても復元できません。API を再び有効にしたときや、API が有効な状態でルーターを再起動したときも、新しい UUID が生成されます。UUID が変わるたびに、API を使うすべてのアプリの設定を更新してください。

API の呼び出しに LuCI へのログインは不要です。認証と送信元の確認を通過した応答と管理者向けの LuCI イベントログには UUID が含まれます。共有前に **UUID を伏せてください**。

`router.example` をルーターの管理用 HTTPS ホスト名、`YOUR_UUID` を現在の API UUID に置き換えます。以下の JSON は例です。POST は設定した保護範囲のインターネット接続を変更するため、必要なときだけ実行してください。

<a id="api-status"></a>

### 保護状態を取得する

`GET /status` は現在のファイアウォールの状態と有効な API 遮断要求を返します。プログラムの判定には `enforcement` を使います。`reason` は表示用で、中国語の場合があります。`last_check` は最後に確認が完了した時刻（Unix 秒）で、記録がなければ省略されることがあります。

```sh
curl -H 'Authorization: Bearer YOUR_UUID' 'https://router.example/cgi-bin/proxy-guard-api/status'
```

HTTP 200

```json
{
  "ok": true,
  "api_version": 2,
  "uuid": "YOUR_UUID",
  "enabled": true,
  "mode": "guard",
  "check_mode": "web",
  "phase": "blocked",
  "enforcement": "blocked",
  "blocked": true,
  "reason": "API 限时断网生效中",
  "block_reasons": [
    "api"
  ],
  "failure_progress": {
    "count": 0,
    "threshold": 3
  },
  "last_check": 1794628800,
  "stale": false,
  "heartbeat": {
    "enabled": false,
    "allowed": true
  },
  "api": {
    "enabled": true,
    "count": 1,
    "remaining": 95
  },
  "requests": [
    {
      "request_id": "example-block-01",
      "remaining": 95
    }
  ],
  "default_seconds": 300,
  "max_seconds": 3600,
  "exit_check": {
    "enabled": false
  }
}
```

| `enforcement` | `blocked` | 意味 |
| --- | --- | --- |
| `blocked` | `true` | 保護対象の通信を遮断中。 |
| `allowing` | `false` | 保護対象の通信を許可中。 |
| `off` | `false` または省略 | 「監視のみ」など、遮断が無効な状態です。 |
| `missing` | 省略 | 保護モードに必要なルールがない。 |
| `unknown` | 省略 | ファイアウォールの状態を取得できない。 |
| `unverified` | 省略 | ルールや動作状態の整合性を確認できていない。 |

保護が有効で通信が許可されていることを示すのは `allowing` だけです。`blocked` が省略されていても通信許可とは判断できません。`enforcement` が `blocked` の場合、`block_reasons` に複数の理由が入ることがあります。

`public_observation` がある場合は直近の PGHB 検査結果を示します。この中の `stale` はその結果の有効期限に関する情報です。現在の通信許可は `enforcement` で確認してください。

| `block_reasons` | 意味 |
| --- | --- |
| `schedule` | スケジュールによる遮断中 |
| `schedule_confirmation` | スケジュール終了時の確認待ち |
| `api` | API による一時遮断中 |
| `passwall_path` | PassWall または PassWall2 の転送ルールの確認待ち |
| `services` | クライアントのサービス起動またはログイベントの確認待ち |
| `connectivity` | HTTPS 接続の確認に失敗 |
| `udp` | UDP 経路の確認に失敗 |
| `exit_mismatch` | 出口 IPv4 が不一致 |
| `exit_unavailable` | 出口 IPv4 を確認できない |
| `permit` | 有効な通信許可を待機中 |

<a id="api-diagnostics"></a>

### 診断を実行する

`GET /diagnostics` はローカルの SOCKS プロキシ経由で検査を行い、その応答に結果を含めます。既定の接続先は PGHB の `/` です。例にある詳細ヘッダーを取得するには、「API 診断で使用する公式の接続先」で「詳細診断」（`/f`）を選び、「保存して適用」をクリックします。確認画面が出たら、設定を確定してから API を呼び出してください。この設定は API 経由の診断にのみ適用されます。 [PGHB の応答仕様](PGHB.ja.md)

API 診断の最短間隔は既定で 60 秒です。`429 diagnostic_cooldown` が返されたら、`Retry-After` で指定された秒数だけ待ってください。

```sh
curl -H 'Authorization: Bearer YOUR_UUID' 'https://router.example/cgi-bin/proxy-guard-api/diagnostics'
```

HTTP 200

```json
{
  "ok": true,
  "uuid": "YOUR_UUID",
  "diagnostics": {
    "ok": true,
    "source": "https://hb.pghb.app/f",
    "checked_at": 1794628800,
    "http_code": 200,
    "curl_code": 0,
    "milliseconds": 117,
    "received_http_status": 200,
    "timings": {
      "proxy_tcp_ms": 1,
      "tls_ready_ms": 85,
      "first_http_byte_ms": 116
    },
    "nonce_verified": true,
    "headers": [
      {
        "name": "x-pghb-ip",
        "value": "203.0.113.10"
      },
      {
        "name": "x-pghb-tls",
        "value": "TLSv1.3"
      },
      {
        "name": "x-pghb-kex",
        "value": "X25519MLKEM768"
      },
      {
        "name": "x-pghb-nonce",
        "value": "0123456789abcdef0123456789abcdef"
      }
    ]
  }
}
```

`milliseconds` は ECH 設定の取得や再試行を含む診断全体の所要時間です。`timings` は最後のリクエスト試行の開始からプロキシへの TCP 接続完了（`proxy_tcp_ms`）、TLS ハンドシェイク完了（`tls_ready_ms`）、HTTP 応答の先頭バイト受信（`first_http_byte_ms`）までの経過時間をミリ秒で示します。合算する必要はありません。

`/f` では `diagnostics.headers` の [`X-PGHB-KEX`](PGHB.ja.md#pghb-kex) で Cloudflare と合意した鍵交換グループを確認できます。ヘッダー名の大文字と小文字は区別されません。この項目がなくても検証結果には影響しません。

`diagnostics.headers` は `X-PGHB-*` の名前と値を応答の順序で返します。値は文字列です。`X-PGHB-IP` または `X-PGHB-Nonce` が重複すると検証に失敗します。その他の重複ヘッダーは別の項目として返せます。UTF-8 以外の値には `"encoding":"base64"` が付きます。`checked_at` は Unix 時刻（秒）です。

<a id="api-block"></a>

### 一時遮断を開始する

`POST /block` は設定した保護範囲のインターネット通信を一時的に遮断します。LAN 制御 API を有効にし、Proxy Guard サービスを「保護モード」で実行してください。既定は 300 秒、初期上限は 3600 秒です。`seconds` の省略または `0` で設定済みの既定値を使います。

`request_id` の省略時はルーターが ID を生成します。指定する場合は英数字、ハイフン、アンダースコアの 8〜64 文字を使います。有効な ID を同じ時間で再送しても期限は変わりません。時間が異なると `409 request_conflict` になります。

同じ API UUID を使うアプリ全体で、同時に有効にできる一時遮断の要求は **8 件まで**です。UUID を変更しても既存の要求は元の期限まで件数に含まれます。

```sh
curl -H 'Authorization: Bearer YOUR_UUID' \
  -H 'Content-Type: application/json' \
  --data '{"seconds":120,"request_id":"example-block-01"}' \
  'https://router.example/cgi-bin/proxy-guard-api/block'
```

HTTP 200

```json
{
  "ok": true,
  "uuid": "YOUR_UUID",
  "request_id": "example-block-01",
  "effective": true,
  "remaining": 120,
  "seconds": 120
}
```

<a id="api-cancel"></a>

### 一時遮断を取り消す

`POST /cancel` には要求 ID が必要です。ローカル API と保護機能を有効にし、保護モードで Proxy Guard サービスを稼働させてください。有効な形式の ID で、要求が期限切れまたは見つからない場合も、`cancelled: true` が返ることがあります。`effective` と `remaining` は残っている API の遮断を表します。スケジュールや稼働確認の失敗による遮断は継続する場合があります。

```sh
curl -H 'Authorization: Bearer YOUR_UUID' \
  -H 'Content-Type: application/json' \
  --data '{"request_id":"example-block-01"}' \
  'https://router.example/cgi-bin/proxy-guard-api/cancel'
```

HTTP 200

```json
{
  "ok": true,
  "uuid": "YOUR_UUID",
  "request_id": "example-block-01",
  "cancelled": true,
  "effective": false,
  "remaining": 0
}
```

<a id="errors"></a>

### よくあるエラー

| HTTP ステータスとエラー | 確認項目 |
| --- | --- |
| 400 `unexpected_query` | URL のクエリを削除し、POST のパラメーターは JSON 本文に入れてください。 |
| 400 `invalid_request_id` | `request_id` には半角英数字、ハイフン、アンダースコアを使い、8〜64 文字で指定してください。 |
| 400 `invalid_duration` | `seconds` は設定した上限以下の正の整数にします。`0` で既定値を使います。 |
| 401 `authentication_required` | UUID がないか無効です。LuCI に表示される現在の値を確認してください。 |
| 403 `https_required` | ルーターの管理用 HTTPS アドレスを使用してください。 |
| 403 `api_disabled` | LuCI で LAN 制御 API を有効にして設定を適用してください。 |
| 403 `lan_required` | ルーターから呼び出し元への[戻り経路](#api-access)を確認してください。状態の取得にも送信元の制限が適用されます。 |
| 409 `configuration_pending` | 新しい設定は確定待ちです。LuCI で確定するか、ロールバックの完了後に再試行します。 |
| 409 `configuration_changed` | 診断中に設定が変更されました。有効な設定を確認して診断をやり直します。 |
| 409 `protection_not_active` | `/block` や `/cancel` を呼び出すには、LAN API が有効で Proxy Guard が保護モードで動作している必要があります。 |
| 409 `request_conflict` | 同じ `request_id` で時間の異なる遮断が有効です。再試行には元の時間を指定し、別の遮断には新しい ID を使います。 |
| 429 `diagnostic_cooldown` | `Retry-After` に示された秒数だけ待ってから再度診断してください。 |
| 429 `too_many_requests` | 既存の要求が期限切れになるのを待つか、[不要な要求を取り消して](#api-cancel)から新しい ID で要求してください。 |
| 502 / 504 | 診断の検査に失敗したかタイムアウトしました。`diagnostics` があれば詳細を確認してください。 |
| 503 `busy` | 別の処理を実行中です。`Retry-After` で指定された秒数を待ってから再試行してください。 |
| 503 `policy_not_ready`、`request_state_unavailable`、`firewall_failed` | ファイアウォールのポリシーが未準備、要求の状態が取得不能、またはルールの更新に失敗しました。保護状態とイベントログを確認してから、同じ要求 ID で再試行してください。 |

[インストール](USAGE.ja.md) · [プライバシー](PRIVACY.ja.md) · [トラブルシューティングと復旧](RECOVERY.ja.md)
