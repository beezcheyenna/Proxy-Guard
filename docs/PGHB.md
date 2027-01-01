# PGHB heartbeat and diagnostics

[English](PGHB.md) · [简体中文](PGHB.zh-CN.md) · [日本語](PGHB.ja.md) · [Русский](PGHB.ru.md) · [فارسی](PGHB.fa.md)

## Which endpoint should I use?

| Endpoint | Use |
| --- | --- |
| Official PGHB `https://hb.pghb.app/` | Lightweight connectivity check through the local SOCKS proxy. Optional exit IPv4 verification can use the same response. Default API endpoint (**Standard heartbeat**). |
| Official PGHB `https://hb.pghb.app/f` | In LuCI, click **Test proxy settings in this form**, then **Run official HTTPS diagnostics**. Diagnostics use the applied proxy settings even if routine checks use third-party sites. To use `/f` for API requests, select **Detailed diagnostics** under **Official endpoint for API diagnostics**. |
| Router `/cgi-bin/proxy-guard-api/*` | Local API on the router. Send the API UUID over HTTPS from loopback or a directly reachable `lan` client. [Access requirements](API.md#api-access) |

[Test proxy settings in this form](USER-GUIDE.md#test-current-proxy) checks HTTPS through SOCKS using the form values, including unsaved edits. It also verifies the exit IPv4 address if enabled. It skips UDP and leaves protection unchanged. A successful PGHB request confirms only that this request passed through SOCKS. Check the overview for the device’s current access status.

<a id="validation-in-proxy-guard-10"></a>
<a id="validation-in-proxy-guard-200"></a>
<a id="validation-in-proxy-guard-201"></a>

<a id="validation-in-proxy-guard-202"></a>
<a id="validation"></a>

## Validation in Proxy Guard 2.1.0

Proxy Guard requires **TLS 1.3** for the official heartbeat (`/`), exit IPv4 verification using that heartbeat and detailed diagnostics (`/f`). The bundled OpenSSL 4.1.1 prefers `X25519MLKEM768` but accepts other mutually supported groups. Third-party HTTPS checks and exit IP lookups support TLS 1.2 or later.

These TLS settings apply only to checks made by Proxy Guard. They do not change the proxy’s own transport, forwarded traffic or incoming connections to the router API.

### ECH and HTTP/2

Proxy Guard prefers Encrypted Client Hello (ECH) for these requests. It negotiates HTTP/2 or HTTP/1.1 independently of ECH. The client can fetch the destination’s HTTPS record from `cloudflare-dns.com` via the same SOCKS5h proxy. The lookup contains no diagnostic nonce. The proxy still resolves the destination and knows its name. [What Cloudflare DNS can see](PRIVACY.md#ech)

ECH requires TLS 1.3 and a usable server configuration. Without one, or after an authenticated ECH rejection, the client can connect without ECH. The real server name (SNI) is then visible in the TLS handshake beyond the proxy exit. If the server supplies a verified replacement configuration, the client tries it once first. The lookup and all attempts share one timeout. A certificate error, timeout or HTTP error at the destination never triggers a retry without ECH.

<a id="pghb-kex"></a>

### Reading the diagnostic headers

`X-PGHB-TLS` shows the TLS version. PGHB checks still require TLS 1.3 if the header is absent. In `/f`, `X-PGHB-KEX` shows the key exchange group negotiated with Cloudflare. `X25519MLKEM768` is a hybrid post-quantum group. `X25519` and `P-256` are classical groups. The header is optional and does not indicate whether ECH succeeded.

### Response checks

- PGHB must return HTTP `200` and the exact body `ネットは広大だわ`. It is 24 bytes of UTF-8, with no newline or BOM.
- For `/f`, Proxy Guard generates a new `X-PGHB-Nonce` and requires the response to echo it exactly. The API UUID goes only to the router.
- The parser treats header names case-insensitively. Repeated `X-PGHB-IP` or `X-PGHB-Nonce` in a header block invalidate the response. Other repeated diagnostic headers are returned as separate records, and ambiguous optional summary fields are omitted.
- Proxy Guard reads up to **32 KiB (32,768 bytes)** of HTTP response headers. When capturing diagnostic headers, the serialized JSON header array must also fit within **32 KiB**. Both limits apply to the whole block or array, including its formatting.
- When exit IPv4 verification uses PGHB, `X-PGHB-IP` must supply the expected IPv4. Optional fields such as country, ASN and browser headers are diagnostic data. Missing optional fields do not count as a connection failure.

Diagnostic `X-PGHB-*` values are returned as strings in response order. Values outside UTF-8 carry `"encoding":"base64"`. Additional well-formed `X-PGHB-*` fields can appear in diagnostics without a plugin update.

## Reading a diagnostic response

| What to check | Response headers |
| --- | --- |
| Exit IP, country and network | `X-PGHB-IP` · `X-PGHB-Country` · `X-PGHB-ASN` |
| TLS version and key exchange group | `X-PGHB-TLS` · `X-PGHB-KEX` |
| HTTP version and request ID | `X-PGHB-HTTP` · `X-PGHB-Ray` |
| Round-trip time to Cloudflare | `X-PGHB-TCP-RTT` · `X-PGHB-QUIC-RTT` |

Treat diagnostic output as sensitive when sharing it. It may include addresses, approximate location, TLS identifiers and fields echoed from the request, such as cookies, authorization or URL queries. [Privacy](PRIVACY.md)

The lightweight `/` response uses the basic IP, country, ASN, TLS and Ray fields. Addresses reported by PGHB describe the request as seen by Cloudflare. For a request through SOCKS, those are observations of the proxy path.

TCP and QUIC RTT describe the connection to Cloudflare, while `milliseconds` in the router API describes the probe from the router. Combine `Timestamp` (seconds) and `Received-MS` (milliseconds within that second) for Cloudflare’s request time. `Edge-IP` belongs to Cloudflare and `IP` is the observed source address.

<a id="detailed-response-fields"></a>
## All `/f` response headers

The `/f` configuration inventory lists **103 headers**. A response can contain fewer. Cloudflare can remove a header when its dynamic value is empty or undefined. Some numeric metrics yield `0` when unavailable. [Cloudflare response header rules](https://developers.cloudflare.com/rules/transform/response-header-modification/#important-remarks) · [Field reference](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/)

[Connection, routing and TLS](#pghb-connection) · [Request information and echoes](#pghb-request) · [Response information and constants](#pghb-response)

<a id="connection-routing-and-tls"></a>
<a id="pghb-connection"></a>

<details>
<summary>Connection, routing and TLS</summary>

| Header | Cloudflare expression or literal | Unit | Missing or unavailable | Used in validation |
| --- | --- | --- | --- | --- |
| `X-PGHB-IP` | `to_string(ip.src)` | — | An IPv6-only result cannot verify IPv4 | Optional exit IPv4 verification |
| `X-PGHB-Country` | `ip.src.country` | — | IP geolocation or ASN unavailable | No |
| `X-PGHB-ASN` | `to_string(ip.src.asnum)` | — | IP geolocation or ASN unavailable | No |
| `X-PGHB-City` | `ip.src.city` | — | IP geolocation or ASN unavailable | No |
| `X-PGHB-Region` | `ip.src.region` | — | IP geolocation or ASN unavailable | No |
| `X-PGHB-Region-Code` | `ip.src.region_code` | — | IP geolocation or ASN unavailable | No |
| `X-PGHB-Continent` | `ip.src.continent` | — | IP geolocation or ASN unavailable | No |
| `X-PGHB-Latitude` | `ip.src.lat` | degrees | IP geolocation or ASN unavailable | No |
| `X-PGHB-Longitude` | `ip.src.lon` | degrees | IP geolocation or ASN unavailable | No |
| `X-PGHB-Metro-Code` | `ip.src.metro_code` | — | IP geolocation or ASN unavailable | No |
| `X-PGHB-Postal-Code` | `ip.src.postal_code` | — | IP geolocation or ASN unavailable | No |
| `X-PGHB-Client-Port` | `to_string(cf.edge.client_port)` | — | Transport details unavailable | No |
| `X-PGHB-Client-TCP` | `to_string(cf.edge.client_tcp)` | — | Transport details unavailable | No |
| `X-PGHB-Edge-IP` | `to_string(cf.edge.server_ip)` | — | Edge data unavailable | No |
| `X-PGHB-Edge-Port` | `to_string(cf.edge.server_port)` | — | Edge data unavailable | No |
| `X-PGHB-HTTP` | `http.request.version` | — | Usually present | No |
| `X-PGHB-SSL` | `to_string(ssl)` | — | Usually present | No |
| `X-PGHB-Delivery-Rate` | `to_string(cf.edge.l4.delivery_rate)` | B/s | L4 statistics unavailable → `0` | No |
| `X-PGHB-TCP-RTT` | `to_string(cf.timings.client_tcp_rtt_msec)` | ms | Non-TCP connection → `0` | No |
| `X-PGHB-QUIC-RTT` | `to_string(cf.timings.client_quic_rtt_msec)` | ms | Non-QUIC connection → `0` | No |
| `X-PGHB-Edge-Time` | `to_string(cf.timings.edge_msec)` | ms | Edge data unavailable | No |
| `X-PGHB-Origin-TTFB` | `to_string(cf.timings.origin_ttfb_msec)` | ms | Origin timing unavailable, such as a cache hit | No |
| `X-PGHB-Worker-Time` | `to_string(cf.timings.worker_msec)` | ms | Worker timing unavailable or no Worker execution | No |
| `X-PGHB-Ray` | `cf.ray_id` | — | Usually present | No |
| `X-PGHB-Zone` | `cf.zone.name` | — | Edge data unavailable | No |
| `X-PGHB-TLS` | `cf.tls_version` | — | TLS handshake data unavailable | No |
| `X-PGHB-KEX` | `set_expression` · [`cf.tls_client_key_exchange_group`](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.tls_client_key_exchange_group/) | — | `UNK` for an unknown group, `NONE` if no named group was negotiated. The header may be absent if TLS metadata is unavailable. | No |
| `X-PGHB-Cipher` | `cf.tls_cipher` | — | TLS handshake data unavailable | No |
| `X-PGHB-TLS-Hello` | `to_string(cf.tls_client_hello_length)` | bytes | TLS handshake data unavailable | No |
| `X-PGHB-Ciphers-SHA1` | `cf.tls_client_ciphers_sha1` | — | TLS handshake data unavailable | No |
| `X-PGHB-TLS-Extensions` | `cf.tls_client_extensions_sha1` | — | TLS handshake data unavailable | No |
| `X-PGHB-Extensions-LE` | `cf.tls_client_extensions_sha1_le` | — | TLS handshake data unavailable | No |
| `X-PGHB-TLS-Client-Random` | `cf.tls_client_random` | — | TLS handshake data unavailable | No |
| `X-PGHB-MTLS-Presented` | `to_string(cf.tls_client_auth.cert_presented)` | — | No applicable mTLS → normally `false` | No |
| `X-PGHB-MTLS-Verified` | `to_string(cf.tls_client_auth.cert_verified)` | — | No applicable mTLS → normally `false` | No |

</details>

<a id="request-information-and-echoes"></a>
<a id="pghb-request"></a>

<details>
<summary>Request information and echoes</summary>

| Header | Cloudflare expression or literal | Unit | Missing or unavailable | Used in validation |
| --- | --- | --- | --- | --- |
| `X-PGHB-Host` | `http.host` | — | Usually present | No |
| `X-PGHB-Method` | `http.request.method` | — | Usually present | No |
| `X-PGHB-Path` | `http.request.uri.path` | — | Usually present | No |
| `X-PGHB-URI` | `http.request.uri` | — | Usually present | No |
| `X-PGHB-Full-URI` | `http.request.full_uri` | — | Usually present | No |
| `X-PGHB-Raw-Path` | `raw.http.request.uri.path` | — | Usually present | No |
| `X-PGHB-Raw-URI` | `raw.http.request.uri` | — | Usually present | No |
| `X-PGHB-Raw-Full-URI` | `raw.http.request.full_uri` | — | Usually present | No |
| `X-PGHB-Query` | `http.request.uri.query` | — | No query string | No |
| `X-PGHB-Raw-Query` | `raw.http.request.uri.query` | — | No query string | No |
| `X-PGHB-URI-Extension` | `http.request.uri.path.extension` | — | No path extension | No |
| `X-PGHB-Timestamp` | `to_string(http.request.timestamp.sec)` | Unix seconds | Edge data unavailable | No |
| `X-PGHB-Received-MS` | `to_string(http.request.timestamp.msec)` | ms within second (0–999) | Edge data unavailable | No |
| `X-PGHB-Request-ID` | `uuidv4(cf.random_seed)` | — | Usually present | No |
| `X-PGHB-Headers-Truncated` | `to_string(http.request.headers.truncated)` | — | Usually present | No |
| `X-PGHB-Verified-Bot` | `to_string(cf.client.bot)` | — | Usually present | No |
| `X-PGHB-Verified-Bot-Category` | `cf.verified_bot_category` | — | Bot category unavailable | No |
| `X-PGHB-Nonce` | `http.request.headers["x-pghb-nonce"][0]` | — | Absent if the request sent no nonce | Nonce match for `/f` |
| `X-PGHB-Accept` | `http.request.headers["accept"][0]` | — | Input header or value absent | No |
| `X-PGHB-Accept-Encoding` | `http.request.headers["accept-encoding"][0]` | — | Input header or value absent | No |
| `X-PGHB-Accept-Language` | `http.request.headers["accept-language"][0]` | — | Input header or value absent | No |
| `X-PGHB-Authorization` | `http.request.headers["authorization"][0]` | — | Input header or value absent | No |
| `X-PGHB-Cookie` | `http.cookie` | — | Input header or value absent | No |
| `X-PGHB-User-Agent` | `http.user_agent` | — | Input header or value absent | No |
| `X-PGHB-Origin` | `http.request.headers["origin"][0]` | — | Input header or value absent | No |
| `X-PGHB-Referer` | `http.referer` | — | Input header or value absent | No |
| `X-PGHB-Range` | `http.request.headers["range"][0]` | — | Input header or value absent | No |
| `X-PGHB-DNT` | `http.request.headers["dnt"][0]` | — | Input header or value absent | No |
| `X-PGHB-GPC` | `http.request.headers["sec-gpc"][0]` | — | Input header or value absent | No |
| `X-PGHB-Save-Data` | `http.request.headers["save-data"][0]` | — | Input header or value absent | No |
| `X-PGHB-Upgrade-Insecure` | `http.request.headers["upgrade-insecure-requests"][0]` | — | Input header or value absent | No |
| `X-PGHB-Sec-Purpose` | `http.request.headers["sec-purpose"][0]` | — | Input header or value absent | No |
| `X-PGHB-Fetch-Dest` | `http.request.headers["sec-fetch-dest"][0]` | — | Input header or value absent | No |
| `X-PGHB-Fetch-Mode` | `http.request.headers["sec-fetch-mode"][0]` | — | Input header or value absent | No |
| `X-PGHB-Fetch-Site` | `http.request.headers["sec-fetch-site"][0]` | — | Input header or value absent | No |
| `X-PGHB-Fetch-User` | `http.request.headers["sec-fetch-user"][0]` | — | Input header or value absent | No |
| `X-PGHB-Client-Hints-UA` | `http.request.headers["sec-ch-ua"][0]` | — | Input header or value absent | No |
| `X-PGHB-Client-Hints-Mobile` | `http.request.headers["sec-ch-ua-mobile"][0]` | — | Input header or value absent | No |
| `X-PGHB-Client-Hints-Platform` | `http.request.headers["sec-ch-ua-platform"][0]` | — | Input header or value absent | No |
| `X-PGHB-UA-Arch` | `http.request.headers["sec-ch-ua-arch"][0]` | — | Input header or value absent | No |
| `X-PGHB-UA-Bitness` | `http.request.headers["sec-ch-ua-bitness"][0]` | — | Input header or value absent | No |
| `X-PGHB-UA-Full-Version-List` | `http.request.headers["sec-ch-ua-full-version-list"][0]` | — | Input header or value absent | No |
| `X-PGHB-UA-Platform-Version` | `http.request.headers["sec-ch-ua-platform-version"][0]` | — | Input header or value absent | No |
| `X-PGHB-Top-Language` | `http.request.accepted_languages[0]` | — | No accepted language available | No |
| `X-PGHB-If-Match` | `http.request.headers["if-match"][0]` | — | Input header or value absent | No |
| `X-PGHB-If-Modified-Since` | `http.request.headers["if-modified-since"][0]` | — | Input header or value absent | No |
| `X-PGHB-If-None-Match` | `http.request.headers["if-none-match"][0]` | — | Input header or value absent | No |
| `X-PGHB-If-Unmodified-Since` | `http.request.headers["if-unmodified-since"][0]` | — | Input header or value absent | No |
| `X-PGHB-Request-Cache-Control` | `http.request.headers["cache-control"][0]` | — | Input header or value absent | No |
| `X-PGHB-Request-Content-Length` | `http.request.headers["content-length"][0]` | bytes | Input header or value absent | No |
| `X-PGHB-Request-Content-Type` | `http.request.headers["content-type"][0]` | — | Input header or value absent | No |
| `X-PGHB-Request-Priority` | `http.request.headers["priority"][0]` | — | Input header or value absent | No |

</details>

<a id="response-information-and-constants"></a>
<a id="pghb-response"></a>

<details>
<summary>Response information and constants</summary>

| Header | Cloudflare expression or literal | Unit | Missing or unavailable | Used in validation |
| --- | --- | --- | --- | --- |
| `X-PGHB-Response-Code` | `to_string(http.response.code)` | — | Usually present | No |
| `X-PGHB-Response-Type` | `http.response.content_type.media_type` | — | Source response field absent | No |
| `X-PGHB-Response-Cache-Control` | `http.response.headers["cache-control"][0]` | — | Source response field absent | No |
| `X-PGHB-Response-Content-Length` | `http.response.headers["content-length"][0]` | bytes | Source response field absent | No |
| `X-PGHB-Response-Encoding` | `http.response.headers["content-encoding"][0]` | — | Source response field absent | No |
| `X-PGHB-Response-ETag` | `http.response.headers["etag"][0]` | — | Source response field absent | No |
| `X-PGHB-Response-Age` | `http.response.headers["age"][0]` | seconds | Source response field absent | No |
| `X-PGHB-Response-Last-Modified` | `http.response.headers["last-modified"][0]` | — | Source response field absent | No |
| `X-PGHB-Response-Location` | `http.response.headers["location"][0]` | — | Source response field absent | No |
| `X-PGHB-Response-Vary` | `http.response.headers["vary"][0]` | — | Source response field absent | No |
| `X-PGHB-Error-Code` | `to_string(cf.response.1xxx_code)` | — | No Cloudflare 1xxx error → `0` | No |
| `X-PGHB-Error-Type` | `cf.response.error_type` | — | No Cloudflare error type | No |
| `X-PGHB-Endpoint` | `full` | — | Static on `/f` | No |
| `X-PGHB-Heartbeat-Version` | `1` | — | Static on `/f` | No |
| `X-PGHB-Schema-Version` | `1` | — | Static on `/f` | No |
| `X-PGHB-Service` | `PGHB` | — | Static on `/f` | No |

The actual HTTP status is checked independently of the diagnostic `X-PGHB-Response-Code` string.

</details>

[User guide](USER-GUIDE.md) · [Local API](API.md) · [Response parser](../package/root/usr/lib/proxy-guard/public-heartbeat.lua#L45-L95)
