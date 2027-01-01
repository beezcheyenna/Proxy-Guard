# 内网 API

[English](API.md) · [简体中文](API.zh-CN.md) · [日本語](API.ja.md) · [Русский](API.ru.md) · [فارسی](API.fa.md)

<a id="local-api"></a>

内网 API 可查询状态、运行诊断。发起或撤回限时断网还需启用保护模式。只使用 LuCI 时，可保持 API 关闭。

**基础地址**  `https://router.example/cgi-bin/proxy-guard-api`

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | [`/status`](#api-status) | 查询保护状态 |
| GET | [`/diagnostics`](#api-diagnostics) | 执行单次诊断 |
| POST | [`/block`](#api-block) | 发起限时断网 |
| POST | [`/cancel`](#api-cancel) | 撤回限时断网 |

<a id="api-access"></a>

## 连接路由器

**所有接口，包括 `GET /status`，都要求 HTTPS 和当前有效的 API UUID。** 在路由器本机调用时，可使用回环地址（`127.0.0.1` 或 `::1`）。从其他设备调用时，路由器必须能通过 `lan` 防火墙区域内的接口直接回到该设备。若回程需经过其他网关，接口会返回 `403 lan_required`。跨网段 VLAN 或 VPN 客户端也可能受此限制。

请使用与路由器管理证书匹配的主机名。使用私有 CA 或自签证书时，可用 curl 的 `--cacert` 指定可信的 CA 或证书。

在 LuCI 打开「内网控制 API」选项卡，勾选「启用内网控制 API」，点击「保存并应用」。如有提示，请确认保留设置。点击「API UUID」旁的「复制 UUID」，在每次请求中带上 `Authorization: Bearer YOUR_UUID`。

要更换 UUID，请在 LuCI 点击「替换 UUID」并确认。替换后，旧 UUID 立即失效。已有的限时断网请求仍按原计划到期，也可以用新 UUID 提前撤回。

关闭 API 并应用设置后，旧 UUID 立即失效，即使回退设置也无法恢复。重新启用 API 或在 API 开启时重启路由器，都会生成新 UUID。每次 UUID 变更后，请将新 UUID 填入所有调用 API 的应用。

调用 API 无需登录 LuCI。通过认证及来源检查的请求会在响应中返回 UUID，管理员也可在 LuCI 事件日志中查看。分享响应或日志前请**遮盖 UUID**。

将 `router.example` 换成路由器的 HTTPS 管理主机名，将 `YOUR_UUID` 换成当前 API UUID。下方 JSON 使用示例值。两个 POST 操作会改变保护范围内的外网访问，请按需调用。

<a id="api-status"></a>

### 查询保护状态

`GET /status` 返回当前防火墙状态和生效中的 API 断网请求。程序应读取 `enforcement`。`reason` 仅供显示，可能为中文。`last_check` 是最近一次完成检测的 Unix 秒级时间戳，无记录时可省略。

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

| `enforcement` | `blocked` | 含义 |
| --- | --- | --- |
| `blocked` | `true` | 受保护流量正在被阻断。 |
| `allowing` | `false` | Proxy Guard 正在放行受保护流量。 |
| `off` | `false` 或省略 | 未启用阻断，例如处于「仅监测」模式。 |
| `missing` | 省略 | 保护模式所需的防火墙规则缺失。 |
| `unknown` | 省略 | 无法读取防火墙状态。 |
| `unverified` | 省略 | 规则或运行状态尚未核验一致。 |

只有 `allowing` 表示保护生效且当前放行。不能把缺少 `blocked` 字段视为已放行。`enforcement` 为 `blocked` 时，`block_reasons` 可同时列出多个原因。

`public_observation`（如有）记录最近一次 PGHB 检测结果。其中的 `stale` 只表示这条记录是否过期。判断当前是否放行，请查看 `enforcement`。

| `block_reasons` | 含义 |
| --- | --- |
| `schedule` | 定时断网生效中 |
| `schedule_confirmation` | 等待定时断网结束时的检测确认 |
| `api` | API 限时断网生效中 |
| `passwall_path` | 等待核验 PassWall 或 PassWall2 转发规则 |
| `services` | 等待客户端服务就绪或日志事件确认 |
| `connectivity` | HTTPS 连通性检测失败 |
| `udp` | UDP 通路检测失败 |
| `exit_mismatch` | 出口 IPv4 不符 |
| `exit_unavailable` | 无法验证出口 IPv4 |
| `permit` | 等待有效的放行许可 |

<a id="api-diagnostics"></a>

### 执行诊断

`GET /diagnostics` 通过本机 SOCKS 代理发起一次检测，并在本次响应中返回结果。默认访问 PGHB `/`。要获取示例中的详细响应头，请在「API 诊断使用的官方接口」中选择「详细诊断」（`/f`），然后点击「保存并应用」。如有确认提示，先保留新配置再请求诊断。此设置只影响 API 诊断。 [PGHB 响应说明](PGHB.zh-CN.md)

两次 API 诊断默认至少间隔 60 秒。收到 `429 diagnostic_cooldown` 时，按 `Retry-After` 指定的秒数等待后再试。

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

`milliseconds` 是诊断总耗时，包含获取 ECH 配置和重试所用的时间。`timings` 各项从最后一次请求尝试开始计时，单位为毫秒。`proxy_tcp_ms` 表示连上本机代理，`tls_ready_ms` 表示完成 TLS 握手，`first_http_byte_ms` 表示收到 HTTP 响应的首字节。各项无需相加。

使用 `/f` 时，可在 `diagnostics.headers` 中查找 [`X-PGHB-KEX`](PGHB.zh-CN.md#pghb-kex)，查看与 Cloudflare 协商的密钥交换组。标头名不区分大小写，缺少该字段不影响校验。

`diagnostics.headers` 按响应顺序列出 `X-PGHB-*` 的名称和值。值以字符串返回。重复的 `X-PGHB-IP` 或 `X-PGHB-Nonce` 会使校验失败，其他同名标头可以分项返回。非 UTF-8 值带有 `"encoding":"base64"`。`checked_at` 是 Unix 秒级时间戳。

<a id="api-block"></a>

### 发起限时断网

`POST /block` 对设定的保护范围限时断网。须启用内网控制 API，且 Proxy Guard 服务正在以「保护模式」运行。默认时长 300 秒，初始上限 3600 秒。省略 `seconds` 或填 `0` 使用配置的默认时长。

省略 `request_id` 时由路由器生成。自定义 ID 使用 8 至 64 个字母、数字、连字符或下划线。相同 ID 和时长重试仍在生效的请求，会保留原到期时间。时长不同会返回 `409 request_conflict`。

共用同一 API UUID 的应用最多可同时保留 **8 个有效的限时断网请求**。更换 UUID 后，已有请求仍占用名额，原到期时间不变。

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

### 撤回限时断网

`POST /cancel` 需提供请求 ID。请确认已启用内网控制 API 和 Proxy Guard，服务正在运行，并且「工作模式」已设为「保护模式」。ID 格式正确但请求已过期或不存在时，仍可返回 `cancelled: true`。`effective` 和 `remaining` 描述仍生效的 API 断网。定时断网和检测故障仍可继续阻断。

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

### 常见错误

| HTTP 状态及错误 | 处理方法 |
| --- | --- |
| 400 `unexpected_query` | 去掉网址中的查询参数。POST 参数放在 JSON 请求体中。 |
| 400 `invalid_request_id` | `request_id` 须包含 8 至 64 个字符，只能使用英文字母、数字、连字符和下划线。 |
| 400 `invalid_duration` | `seconds` 应为不超过配置上限的正整数。填 `0` 表示使用默认时长。 |
| 401 `authentication_required` | UUID 缺失或无效，核对 LuCI 显示的当前值。 |
| 403 `https_required` | 请使用路由器的 HTTPS 管理地址。 |
| 403 `api_disabled` | 请在 LuCI 启用内网控制 API 并应用设置。 |
| 403 `lan_required` | 检查[路由器到调用端的回程路由](#api-access)。查询状态也要满足来源限制。 |
| 409 `configuration_pending` | 新配置待确认。请在 LuCI 确认配置，或等回退完成后重试。 |
| 409 `configuration_changed` | 诊断过程中配置发生变化。核对当前生效的设置后重新运行诊断。 |
| 409 `protection_not_active` | 调用 `/block` 或 `/cancel` 前，确认 Proxy Guard 正在以保护模式运行，且内网 API 已启用。 |
| 409 `request_conflict` | 同一 `request_id` 的断网请求仍在生效，但时长不同。重试时沿用原时长。另一次断网请用新 ID。 |
| 429 `diagnostic_cooldown` | 按 `Retry-After` 指定的秒数等待，再运行诊断。 |
| 429 `too_many_requests` | 等已有请求到期，或[撤回不再需要的请求](#api-cancel)，再使用新 ID 发起断网。 |
| 502 / 504 | 诊断检测失败或超时。有 `diagnostics` 时可查看其中的详情。 |
| 503 `busy` | 另一个操作正在进行。按 `Retry-After` 给出的秒数等待后重试。 |
| 503 `policy_not_ready`、`request_state_unavailable` 或 `firewall_failed` | 防火墙策略未就绪、断网请求状态不可用或更新规则失败。先查看保护状态和事件日志，再重试同一请求 ID。 |

[安装指南](USAGE.zh-CN.md) · [隐私说明](PRIVACY.zh-CN.md) · [故障排查与恢复](RECOVERY.zh-CN.md)
