# 内网 API

[English](API.md) · [简体中文](API.zh-CN.md) · [日本語](API.ja.md) · [Русский](API.ru.md) · [فارسی](API.fa.md)

<a id="local-api"></a>

程序可通过内网 API 查询状态、执行诊断、发起或撤回限时断网。只用 LuCI 管理时，可以保持关闭。

**基础地址**  `https://router.example/cgi-bin/proxy-guard-api`

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | [`/status`](#api-status) | 查询保护状态 |
| GET | [`/diagnostics`](#api-diagnostics) | 执行单次诊断 |
| POST | [`/block`](#api-block) | 发起限时断网 |
| POST | [`/cancel`](#api-cancel) | 撤回限时断网 |

## 连接路由器

在 LuCI 的「内网控制 API」启用接口，点「保存并应用」，如有提示再确认保留设置。同一页会显示可复制的 **API UUID**。每次请求都要带 `Authorization: Bearer YOUR_UUID`。

在 LuCI 点击「替换 UUID」、重新启用 API 或在 API 启用时重启路由器，都会生成新 UUID。旧 UUID 立即失效，请同步更新调用程序。已有的限时断网保持原到期时间，可用新 UUID 撤回。

调用 API 无需登录 LuCI。通过认证及来源检查的请求会在响应中返回 UUID，管理员也可在 LuCI 事件日志中查看。分享响应或日志前请**遮盖 UUID**。

**请求路由器原有的 HTTPS 管理地址。** API 接受本机回环，或能经名为 `lan` 的防火墙区域内的设备直接回程的来源。必须经其他网关才能到达的来源会被拒绝。其他内网区域、三层 VLAN 或 VPN 来源可能返回 `403 lan_required`。请使用证书对应的主机名。若路由器使用私有 CA 或自签证书，可用 curl 的 `--cacert` 指定可信的 CA 或路由器证书。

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
| `off` | `false` 或省略 | 保护未生效，例如处于仅监测模式。 |
| `missing` | 省略 | 保护模式所需的防火墙规则缺失。 |
| `unknown` | 省略 | 无法读取防火墙状态。 |
| `unverified` | 省略 | 规则或运行状态尚未核验一致。 |

只有 `allowing` 表示保护生效且当前放行。不能把缺少 `blocked` 字段视为已放行。`enforcement` 为 `blocked` 时，`block_reasons` 可同时列出多个原因。

| `block_reasons` | 含义 |
| --- | --- |
| `schedule` | 定时保护生效中 |
| `schedule_confirmation` | 等待定时保护结束时的检测确认 |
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

`GET /diagnostics` 通过本机 SOCKS 发起一次检测，并在同一次请求中返回结果。「API 刷新地址」默认使用 PGHB `/`。要取得示例里的详细标头，请先在设置里选择 `/f` 并应用。 [PGHB 响应说明](PGHB.zh-CN.md)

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

`diagnostics.headers` 按响应顺序列出 `X-PGHB-*` 的名称和值。值以字符串返回。重复的 `X-PGHB-IP` 或 `X-PGHB-Nonce` 会使校验失败，其他同名标头可以分项返回。非 UTF-8 值带有 `"encoding":"base64"`。`checked_at` 是 Unix 秒级时间戳。

<a id="api-block"></a>

### 发起限时断网

`POST /block` 要求保护模式已启用，断网作用于配置的保护范围。默认时长 300 秒，初始上限 3600 秒。省略 `seconds` 或填 `0` 使用配置的默认时长。省略 `request_id` 时由路由器生成。自定义 ID 使用 8 至 64 个字母、数字、连字符或下划线。相同 ID 和时长重试仍在生效的请求，会保留原到期时间。时长不同会返回 `409 request_conflict`。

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

`POST /cancel` 需提供请求 ID。内网 API 和保护功能须已启用，工作模式为「保护」，且 Proxy Guard 服务正在运行。ID 格式正确但请求已过期或不存在时，仍可返回 `cancelled: true`。`effective` 和 `remaining` 描述仍生效的 API 断网。定时保护和检测故障仍可继续阻断。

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
| 401 `authentication_required` | UUID 缺失或无效，核对 LuCI 显示的当前值。 |
| 403 `https_required`、`api_disabled` 或 `lan_required` | 检查 HTTPS、API 开关或调用端到 `lan` 防火墙区域的路径。 |
| 409 `configuration_pending`、`configuration_changed`、`protection_not_active` 或 `request_conflict` | 完成并确认设置后重试诊断，或核对保护模式及请求 ID 对应的时长。 |
| 429 | 诊断仍在冷却，或有效请求数达到上限。有 `Retry-After` 时按响应给的时间等待。 |
| 502 / 504 | 诊断检测失败或超时。有 `diagnostics` 时可查看其中的详情。 |
| 503 `busy` | 另一个操作正在进行。按 `Retry-After` 给出的秒数等待后重试。 |
| 503 `policy_not_ready`、`request_state_unavailable` 或 `firewall_failed` | 防火墙策略未就绪、断网请求状态不可用或更新规则失败。先查看保护状态和事件日志，再重试同一请求 ID。 |

[安装指南](USAGE.zh-CN.md) · [隐私说明](PRIVACY.zh-CN.md) · [故障排查与恢复](RECOVERY.zh-CN.md)
