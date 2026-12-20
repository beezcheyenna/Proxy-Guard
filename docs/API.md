# Local API

[English](API.md) · [简体中文](API.zh-CN.md) · [日本語](API.ja.md) · [Русский](API.ru.md) · [فارسی](API.fa.md)

<a id="local-api"></a>

The optional API lets programs read status, run diagnostics and start or cancel a timed block. Leave it off if you only use LuCI.

**Base URL**  `https://router.example/cgi-bin/proxy-guard-api`

| Method | Path | Purpose |
| --- | --- | --- |
| GET | [`/status`](#api-status) | Read protection status |
| GET | [`/diagnostics`](#api-diagnostics) | Run a one-time check |
| POST | [`/block`](#api-block) | Start a timed Internet block |
| POST | [`/cancel`](#api-cancel) | Cancel a timed block |

## Connect to the router

In LuCI, enable **Local control API**, click **Save & Apply**, and confirm if prompted. Copy the **API UUID** shown in the same tab. Send it as `Authorization: Bearer YOUR_UUID` with every request.

Use **Replace UUID** in LuCI to rotate the credential. Re-enabling the API or rebooting the router with the API enabled also generates a new UUID. The old UUID expires immediately. Update callers. Existing timed blocks keep their expiry and can be cancelled with the new UUID.

API calls require no LuCI login. Accepted requests return the UUID, which administrators can also see in the LuCI event log. **Redact it before sharing responses or logs.**

**Use the router’s existing management HTTPS address.** The API allows loopback or a peer with a directly connected return route through a device in the firewall zone named `lan`. Sources reached through another gateway are rejected. Other LAN zones, routed VLANs and VPN clients may receive `403 lan_required`. Use a hostname covered by the router certificate. For a private CA or a self-signed router certificate, supply the trusted CA or certificate with curl’s `--cacert` option.

Replace `router.example` with the router’s HTTPS hostname and `YOUR_UUID` with its current API UUID. The JSON below shows example responses with placeholder values. Call the POST endpoints only when you intend to change Internet access for the configured protection scope.

<a id="api-status"></a>

### Read the protection status

`GET /status` returns the current firewall state and active API blocks. Use `enforcement` for decisions. `reason` is display text and may be in Chinese. `last_check` is the last completed check time in Unix seconds, omitted if no check is recorded.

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

| `enforcement` | `blocked` | Meaning |
| --- | --- | --- |
| `blocked` | `true` | Protected traffic is blocked. |
| `allowing` | `false` | Proxy Guard allows protected traffic. |
| `off` | `false` or omitted | Protection is inactive, for example in monitor mode. |
| `missing` | omitted | Protect mode requires rules that are missing. |
| `unknown` | omitted | The firewall state could not be read. |
| `unverified` | omitted | Rules or runtime state could not be verified. |

Only `allowing` confirms that Proxy Guard is allowing traffic under protection. A missing `blocked` field does not establish access. When `enforcement` is `blocked`, `block_reasons` can list several simultaneous causes.

| `block_reasons` | Meaning |
| --- | --- |
| `schedule` | Scheduled block |
| `schedule_confirmation` | Waiting for the check at the end of a scheduled block |
| `api` | Timed API block |
| `passwall_path` | Waiting for PassWall or PassWall2 forwarding rules to be verified |
| `services` | Waiting for client services or a log event |
| `connectivity` | HTTPS connectivity check failed |
| `udp` | UDP path check failed |
| `exit_mismatch` | Exit IPv4 did not match |
| `exit_unavailable` | Exit IPv4 could not be verified |
| `permit` | Waiting for a valid access permit |

<a id="api-diagnostics"></a>

### Run diagnostics

`GET /diagnostics` makes an on-demand request through local SOCKS and returns its result in the same response. **API refresh endpoint** defaults to PGHB `/`. To get the detailed headers in the example, select `/f` and apply the setting first. [PGHB response reference](PGHB.md)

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
        "name": "x-pghb-nonce",
        "value": "0123456789abcdef0123456789abcdef"
      }
    ]
  }
}
```

`diagnostics.headers` lists `X-PGHB-*` names and values in response order as strings. Repeated `X-PGHB-IP` or `X-PGHB-Nonce` headers fail validation. Other repeated headers can appear as separate entries. Non-UTF-8 values include `"encoding":"base64"`. `checked_at` is a Unix timestamp in seconds.

<a id="api-block"></a>

### Start a timed block

`POST /block` requires active protection mode. The block applies to the configured protection scope. The default is 300 seconds and the initial maximum is 3,600 seconds. Omit `seconds` or use `0` for the configured default. The router generates an ID if you omit `request_id`. A supplied ID must be 8–64 characters using letters, digits, hyphens or underscores. Retrying an active ID with the same duration keeps its original expiry. A different duration returns `409 request_conflict`.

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

### Cancel a timed block

`POST /cancel` requires the request ID, an active local API, protection enabled in **Protect** mode and a running Proxy Guard service. The API can return `cancelled: true` for a valid ID that has already expired or has no matching request. `effective` and `remaining` describe any API block still active. Scheduled blocks and failed health checks can still block traffic.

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

### Common errors

| HTTP status and error | What to check |
| --- | --- |
| 401 `authentication_required` | The UUID is missing or invalid. Check the value shown in LuCI. |
| 403 `https_required`, `api_disabled` or `lan_required` | Check HTTPS, the API switch or the peer’s route into the `lan` firewall zone. |
| 409 `configuration_pending`, `configuration_changed`, `protection_not_active` or `request_conflict` | Confirm settings before retrying a diagnostic, verify protection mode for timed blocks, or use an ID with a matching duration. |
| 429 | A diagnostic cooldown or active-request limit applies. Respect `Retry-After` when present. |
| 502 / 504 | The diagnostic request failed or timed out. Consult `diagnostics` for details when present. |
| 503 `busy` | Another operation is in progress. Wait the number of seconds in `Retry-After` before retrying. |
| 503 `policy_not_ready`, `request_state_unavailable` or `firewall_failed` | The firewall policy is not ready, request state is unavailable, or a rule update failed. Check protection status and the event log before retrying the same request ID. |

[Installation](USAGE.md) · [Privacy](PRIVACY.md) · [Troubleshooting and recovery](RECOVERY.md)
