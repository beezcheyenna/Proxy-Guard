# PGHB 心跳与诊断

[English](PGHB.md) · [简体中文](PGHB.zh-CN.md) · [日本語](PGHB.ja.md) · [Русский](PGHB.ru.md) · [فارسی](PGHB.fa.md)

## 三个入口分别做什么

| 入口 | 用途 |
| --- | --- |
| 官方 PGHB `https://hb.pghb.app/` | 通过本机 SOCKS 做轻量连通性检测，开启出口 IPv4 校验后也可复用这份响应。API 诊断默认使用此地址（「普通心跳」）。 |
| 官方 PGHB `https://hb.pghb.app/f` | 在 LuCI 点击「测试表单中的代理设置」，再点击「运行官方 HTTPS 详细诊断」。即使日常检测使用第三方网站，详细诊断也会通过已生效的代理设置访问此地址。如需让 API 诊断也访问 `/f`，请在「API 诊断使用的官方接口」中选择「详细诊断」。 |
| 路由器 `/cgi-bin/proxy-guard-api/*` | 路由器的内网控制接口。通过 HTTPS 携带 API UUID 访问，来源须为本机回环地址或路由器可经 `lan` 直接到达的客户端。[访问条件](API.zh-CN.md#api-access) |

点击「[测试表单中的代理设置](USER-GUIDE.zh-CN.md#test-current-proxy)」会立即用表单中的设置（包括尚未保存的修改）通过 SOCKS 测试 HTTPS。如果启用了出口 IPv4 校验，还会核对出口地址。测试不检查 UDP，也不改变保护状态。PGHB 请求成功只说明本次请求已通过 SOCKS。设备当前是否放行，请查看概览。

<a id="proxy-guard-202-的校验规则"></a>
<a id="validation"></a>

## Proxy Guard 2.1.0 的校验规则

官方心跳（`/`）、使用心跳响应的出口 IPv4 校验和详细诊断（`/f`）均要求 **TLS 1.3**。内置 OpenSSL 4.1.1 优先使用 `X25519MLKEM768`，也可协商双方支持的其他密钥交换组。第三方 HTTPS 检测和第三方出口 IP 查询支持 TLS 1.2 及以上版本。

这些 TLS 设置只用于插件发起的检测，不影响代理自身的传输连接、设备转发流量或路由器 API 的入站连接。

### ECH 与 HTTP/2

上述请求优先使用加密客户端问候（ECH），并独立协商 HTTP/2 或 HTTP/1.1。插件可通过同一个 SOCKS5h 代理向 `cloudflare-dns.com` 查询目标域名的 HTTPS 记录，获取 ECH 配置。查询不含诊断随机数。目标域名仍由代理解析，代理知道该域名。[Cloudflare DNS 能看到哪些信息](PRIVACY.zh-CN.md#ech)

ECH 需要 TLS 1.3 和可用的服务端配置。若未取得可用配置，或已验证服务端明确拒绝 ECH，插件可以不使用 ECH 建立连接。此时，代理出口之后的 TLS 握手会暴露真实服务器名称（SNI）。若服务端提供了通过验证的新配置，插件会先用它重试一次。查询和重试均计入原超时时间。遇到目标站证书错误、超时或 HTTP 错误时，插件不会关闭 ECH 重试。

<a id="pghb-kex"></a>

### 诊断响应头

`X-PGHB-TLS` 显示 TLS 版本。即使没有这个响应头，PGHB 检测仍要求 TLS 1.3。详细诊断 `/f` 中的 `X-PGHB-KEX` 显示与 Cloudflare 协商的密钥交换组。`X25519MLKEM768` 表示混合后量子密钥交换，`X25519` 和 `P-256` 表示传统密钥交换。这个响应头可省略，也不能用来判断 ECH 是否生效。

### 响应校验

- PGHB 必须返回 HTTP `200`，正文逐字节匹配 `ネットは広大だわ`。正文是 24 字节的 UTF-8，无换行或 BOM。
- 请求 `/f` 时，插件会生成新的 `X-PGHB-Nonce`，响应必须原样回显该值。API UUID 只发给路由器。
- 标头名不区分大小写。同一个标头块内重复的 `X-PGHB-IP` 或 `X-PGHB-Nonce` 会使校验失败。其他诊断标头的重复项可分别返回，有歧义的可选摘要字段会省略。
- 插件读取的 HTTP 响应头上限为 **32 KiB（32,768 字节）**。捕获诊断标头时，标头数组序列化后的 JSON 也须在 **32 KiB** 以内。两处都是总量限制，计入格式开销。
- 启用出口 IPv4 校验并选择 PGHB 时，`X-PGHB-IP` 必须提供匹配预期的 IPv4。国家或地区、ASN、浏览器标头等可选字段用于诊断，缺失时不会因此判定连接故障。

诊断中的 `X-PGHB-*` 值按响应顺序以字符串返回，非 UTF-8 值带有 `"encoding":"base64"`。服务端新增格式有效的 `X-PGHB-*` 标头时，诊断可以直接返回。

## 如何看诊断结果

| 要查看的信息 | 响应头 |
| --- | --- |
| 出口 IP、国家或地区、运营商网络 | `X-PGHB-IP` · `X-PGHB-Country` · `X-PGHB-ASN` |
| TLS 版本与密钥交换组 | `X-PGHB-TLS` · `X-PGHB-KEX` |
| HTTP 版本与请求 ID | `X-PGHB-HTTP` · `X-PGHB-Ray` |
| 到 Cloudflare 的往返时间 | `X-PGHB-TCP-RTT` · `X-PGHB-QUIC-RTT` |

分享诊断前请检查并遮盖敏感值。结果可能含地址、近似地理位置、TLS 标识或请求回显，如 Cookie、Authorization 和 URL 查询参数。 [隐私说明](PRIVACY.zh-CN.md)

轻量 `/` 使用 IP、国家或地区、ASN、TLS 和 Ray 五个基础字段。PGHB 返回的地址是 Cloudflare 看到的请求来源。路由器经 SOCKS 请求时，这些信息反映的是代理出口路径。

TCP 和 QUIC RTT 反映到 Cloudflare 的连接，路由器 API 的 `milliseconds` 是路由器自身的探测耗时。Cloudflare 收到请求的时间由 `Timestamp` 的秒数和 `Received-MS` 的秒内毫秒数组成。`Edge-IP` 是 Cloudflare 边缘地址，`IP` 是观测到的请求来源地址。

<a id="详细响应字段"></a>
## `/f` 完整响应头参考

所列 `/f` 配置清单有 **103 项标头**。单次响应可能少于这个数量。动态值为空或未定义时，Cloudflare 可能省略对应标头。部分数值不可用时会返回 `0`。 [Cloudflare 响应头规则](https://developers.cloudflare.com/rules/transform/response-header-modification/#important-remarks) · [字段参考](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/)

[连接、路由与 TLS](#pghb-connection) · [请求信息与回显](#pghb-request) · [响应信息与常量](#pghb-response)

<a id="连接路由与-tls"></a>
<a id="pghb-connection"></a>

<details>
<summary>连接、路由与 TLS</summary>

| 标头 | Cloudflare 表达式或固定值 | 单位 | 缺失或不可用 | 是否参与校验 |
| --- | --- | --- | --- | --- |
| `X-PGHB-IP` | `to_string(ip.src)` | — | 只返回 IPv6 时无法校验 IPv4 | 可选出口 IPv4 校验 |
| `X-PGHB-Country` | `ip.src.country` | — | IP 地理位置或 ASN 不可用 | 否 |
| `X-PGHB-ASN` | `to_string(ip.src.asnum)` | — | IP 地理位置或 ASN 不可用 | 否 |
| `X-PGHB-City` | `ip.src.city` | — | IP 地理位置或 ASN 不可用 | 否 |
| `X-PGHB-Region` | `ip.src.region` | — | IP 地理位置或 ASN 不可用 | 否 |
| `X-PGHB-Region-Code` | `ip.src.region_code` | — | IP 地理位置或 ASN 不可用 | 否 |
| `X-PGHB-Continent` | `ip.src.continent` | — | IP 地理位置或 ASN 不可用 | 否 |
| `X-PGHB-Latitude` | `ip.src.lat` | 度 | IP 地理位置或 ASN 不可用 | 否 |
| `X-PGHB-Longitude` | `ip.src.lon` | 度 | IP 地理位置或 ASN 不可用 | 否 |
| `X-PGHB-Metro-Code` | `ip.src.metro_code` | — | IP 地理位置或 ASN 不可用 | 否 |
| `X-PGHB-Postal-Code` | `ip.src.postal_code` | — | IP 地理位置或 ASN 不可用 | 否 |
| `X-PGHB-Client-Port` | `to_string(cf.edge.client_port)` | — | 传输层信息不可用 | 否 |
| `X-PGHB-Client-TCP` | `to_string(cf.edge.client_tcp)` | — | 传输层信息不可用 | 否 |
| `X-PGHB-Edge-IP` | `to_string(cf.edge.server_ip)` | — | 边缘数据不可用 | 否 |
| `X-PGHB-Edge-Port` | `to_string(cf.edge.server_port)` | — | 边缘数据不可用 | 否 |
| `X-PGHB-HTTP` | `http.request.version` | — | 通常有值 | 否 |
| `X-PGHB-SSL` | `to_string(ssl)` | — | 通常有值 | 否 |
| `X-PGHB-Delivery-Rate` | `to_string(cf.edge.l4.delivery_rate)` | 字节/秒 | 无 L4 统计时为 `0` | 否 |
| `X-PGHB-TCP-RTT` | `to_string(cf.timings.client_tcp_rtt_msec)` | 毫秒 | 非 TCP 连接时为 `0` | 否 |
| `X-PGHB-QUIC-RTT` | `to_string(cf.timings.client_quic_rtt_msec)` | 毫秒 | 非 QUIC 连接时为 `0` | 否 |
| `X-PGHB-Edge-Time` | `to_string(cf.timings.edge_msec)` | 毫秒 | 边缘数据不可用 | 否 |
| `X-PGHB-Origin-TTFB` | `to_string(cf.timings.origin_ttfb_msec)` | 毫秒 | 源站计时不可用，例如缓存命中 | 否 |
| `X-PGHB-Worker-Time` | `to_string(cf.timings.worker_msec)` | 毫秒 | 无 Worker 执行或计时数据 | 否 |
| `X-PGHB-Ray` | `cf.ray_id` | — | 通常有值 | 否 |
| `X-PGHB-Zone` | `cf.zone.name` | — | 边缘数据不可用 | 否 |
| `X-PGHB-TLS` | `cf.tls_version` | — | 无可用 TLS 握手数据 | 否 |
| `X-PGHB-KEX` | `set_expression` · [`cf.tls_client_key_exchange_group`](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.tls_client_key_exchange_group/) | — | `UNK` 表示组未知，`NONE` 表示未协商命名组。缺少 TLS 元数据时可能省略该标头。 | 否 |
| `X-PGHB-Cipher` | `cf.tls_cipher` | — | 无可用 TLS 握手数据 | 否 |
| `X-PGHB-TLS-Hello` | `to_string(cf.tls_client_hello_length)` | 字节 | 无可用 TLS 握手数据 | 否 |
| `X-PGHB-Ciphers-SHA1` | `cf.tls_client_ciphers_sha1` | — | 无可用 TLS 握手数据 | 否 |
| `X-PGHB-TLS-Extensions` | `cf.tls_client_extensions_sha1` | — | 无可用 TLS 握手数据 | 否 |
| `X-PGHB-Extensions-LE` | `cf.tls_client_extensions_sha1_le` | — | 无可用 TLS 握手数据 | 否 |
| `X-PGHB-TLS-Client-Random` | `cf.tls_client_random` | — | 无可用 TLS 握手数据 | 否 |
| `X-PGHB-MTLS-Presented` | `to_string(cf.tls_client_auth.cert_presented)` | — | 未使用 mTLS 时通常为 `false` | 否 |
| `X-PGHB-MTLS-Verified` | `to_string(cf.tls_client_auth.cert_verified)` | — | 未使用 mTLS 时通常为 `false` | 否 |

</details>

<a id="请求信息与回显"></a>
<a id="pghb-request"></a>

<details>
<summary>请求信息与回显</summary>

| 标头 | Cloudflare 表达式或固定值 | 单位 | 缺失或不可用 | 是否参与校验 |
| --- | --- | --- | --- | --- |
| `X-PGHB-Host` | `http.host` | — | 通常有值 | 否 |
| `X-PGHB-Method` | `http.request.method` | — | 通常有值 | 否 |
| `X-PGHB-Path` | `http.request.uri.path` | — | 通常有值 | 否 |
| `X-PGHB-URI` | `http.request.uri` | — | 通常有值 | 否 |
| `X-PGHB-Full-URI` | `http.request.full_uri` | — | 通常有值 | 否 |
| `X-PGHB-Raw-Path` | `raw.http.request.uri.path` | — | 通常有值 | 否 |
| `X-PGHB-Raw-URI` | `raw.http.request.uri` | — | 通常有值 | 否 |
| `X-PGHB-Raw-Full-URI` | `raw.http.request.full_uri` | — | 通常有值 | 否 |
| `X-PGHB-Query` | `http.request.uri.query` | — | 没有查询参数 | 否 |
| `X-PGHB-Raw-Query` | `raw.http.request.uri.query` | — | 没有查询参数 | 否 |
| `X-PGHB-URI-Extension` | `http.request.uri.path.extension` | — | 路径没有扩展名 | 否 |
| `X-PGHB-Timestamp` | `to_string(http.request.timestamp.sec)` | Unix 秒 | 边缘数据不可用 | 否 |
| `X-PGHB-Received-MS` | `to_string(http.request.timestamp.msec)` | 秒内毫秒数（0–999） | 边缘数据不可用 | 否 |
| `X-PGHB-Request-ID` | `uuidv4(cf.random_seed)` | — | 通常有值 | 否 |
| `X-PGHB-Headers-Truncated` | `to_string(http.request.headers.truncated)` | — | 通常有值 | 否 |
| `X-PGHB-Verified-Bot` | `to_string(cf.client.bot)` | — | 通常有值 | 否 |
| `X-PGHB-Verified-Bot-Category` | `cf.verified_bot_category` | — | 没有可用的 Bot 分类 | 否 |
| `X-PGHB-Nonce` | `http.request.headers["x-pghb-nonce"][0]` | — | 请求未携带随机数时缺失 | `/f` 随机数匹配 |
| `X-PGHB-Accept` | `http.request.headers["accept"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Accept-Encoding` | `http.request.headers["accept-encoding"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Accept-Language` | `http.request.headers["accept-language"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Authorization` | `http.request.headers["authorization"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Cookie` | `http.cookie` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-User-Agent` | `http.user_agent` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Origin` | `http.request.headers["origin"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Referer` | `http.referer` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Range` | `http.request.headers["range"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-DNT` | `http.request.headers["dnt"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-GPC` | `http.request.headers["sec-gpc"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Save-Data` | `http.request.headers["save-data"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Upgrade-Insecure` | `http.request.headers["upgrade-insecure-requests"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Sec-Purpose` | `http.request.headers["sec-purpose"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Fetch-Dest` | `http.request.headers["sec-fetch-dest"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Fetch-Mode` | `http.request.headers["sec-fetch-mode"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Fetch-Site` | `http.request.headers["sec-fetch-site"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Fetch-User` | `http.request.headers["sec-fetch-user"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Client-Hints-UA` | `http.request.headers["sec-ch-ua"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Client-Hints-Mobile` | `http.request.headers["sec-ch-ua-mobile"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Client-Hints-Platform` | `http.request.headers["sec-ch-ua-platform"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-UA-Arch` | `http.request.headers["sec-ch-ua-arch"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-UA-Bitness` | `http.request.headers["sec-ch-ua-bitness"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-UA-Full-Version-List` | `http.request.headers["sec-ch-ua-full-version-list"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-UA-Platform-Version` | `http.request.headers["sec-ch-ua-platform-version"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Top-Language` | `http.request.accepted_languages[0]` | — | 没有可用的首选语言 | 否 |
| `X-PGHB-If-Match` | `http.request.headers["if-match"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-If-Modified-Since` | `http.request.headers["if-modified-since"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-If-None-Match` | `http.request.headers["if-none-match"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-If-Unmodified-Since` | `http.request.headers["if-unmodified-since"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Request-Cache-Control` | `http.request.headers["cache-control"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Request-Content-Length` | `http.request.headers["content-length"][0]` | 字节 | 请求未携带该标头或值 | 否 |
| `X-PGHB-Request-Content-Type` | `http.request.headers["content-type"][0]` | — | 请求未携带该标头或值 | 否 |
| `X-PGHB-Request-Priority` | `http.request.headers["priority"][0]` | — | 请求未携带该标头或值 | 否 |

</details>

<a id="响应信息与常量"></a>
<a id="pghb-response"></a>

<details>
<summary>响应信息与常量</summary>

| 标头 | Cloudflare 表达式或固定值 | 单位 | 缺失或不可用 | 是否参与校验 |
| --- | --- | --- | --- | --- |
| `X-PGHB-Response-Code` | `to_string(http.response.code)` | — | 通常有值 | 否 |
| `X-PGHB-Response-Type` | `http.response.content_type.media_type` | — | 源响应字段缺失 | 否 |
| `X-PGHB-Response-Cache-Control` | `http.response.headers["cache-control"][0]` | — | 源响应字段缺失 | 否 |
| `X-PGHB-Response-Content-Length` | `http.response.headers["content-length"][0]` | 字节 | 源响应字段缺失 | 否 |
| `X-PGHB-Response-Encoding` | `http.response.headers["content-encoding"][0]` | — | 源响应字段缺失 | 否 |
| `X-PGHB-Response-ETag` | `http.response.headers["etag"][0]` | — | 源响应字段缺失 | 否 |
| `X-PGHB-Response-Age` | `http.response.headers["age"][0]` | 秒 | 源响应字段缺失 | 否 |
| `X-PGHB-Response-Last-Modified` | `http.response.headers["last-modified"][0]` | — | 源响应字段缺失 | 否 |
| `X-PGHB-Response-Location` | `http.response.headers["location"][0]` | — | 源响应字段缺失 | 否 |
| `X-PGHB-Response-Vary` | `http.response.headers["vary"][0]` | — | 源响应字段缺失 | 否 |
| `X-PGHB-Error-Code` | `to_string(cf.response.1xxx_code)` | — | 无 Cloudflare 1xxx 错误时为 `0` | 否 |
| `X-PGHB-Error-Type` | `cf.response.error_type` | — | 没有 Cloudflare 错误分类 | 否 |
| `X-PGHB-Endpoint` | `full` | — | `/f` 固定值 | 否 |
| `X-PGHB-Heartbeat-Version` | `1` | — | `/f` 固定值 | 否 |
| `X-PGHB-Schema-Version` | `1` | — | `/f` 固定值 | 否 |
| `X-PGHB-Service` | `PGHB` | — | `/f` 固定值 | 否 |

插件独立检查实际 HTTP 状态，`X-PGHB-Response-Code` 字符串仅供诊断。

</details>

[使用指南](USER-GUIDE.zh-CN.md) · [内网 API](API.zh-CN.md) · [响应解析源码](../package/root/usr/lib/proxy-guard/public-heartbeat.lua#L45-L95)
