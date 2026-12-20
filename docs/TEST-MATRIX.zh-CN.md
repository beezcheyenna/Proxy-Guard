# 兼容性测试矩阵

[English](TEST-MATRIX.md) · [简体中文](TEST-MATRIX.zh-CN.md) · [日本語](TEST-MATRIX.ja.md) · [Русский](TEST-MATRIX.ru.md) · [فارسی](TEST-MATRIX.fa.md)

以下兼容性结果基于 `x86_64` 虚拟机环境，实际表现可能因硬件平台、固件及网络配置而异。

<a id="已验证环境"></a>

## 已验证的固件

- **IPK** — OpenWrt 24.10.8 · ImmortalWrt 24.10.7 · iStoreOS 24.10.8-2026073111
- **APK** — OpenWrt 25.12.6 · ImmortalWrt 25.12.2 · iStoreOS 25.12.6-2026112721

## 客户端、内核与转发模式

下列组合在 Proxy Guard `2.0.0-7`（IPK）和 `2.0.0-r7`（APK）上通过了故障阻断和恢复验证。

| 客户端版本 | 内核版本 | 转发模式 |
| --- | --- | --- |
| PassWall 26.12.13-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP REDIRECT + UDP TPROXY · TCP/UDP TPROXY |
| PassWall2 26.12.1-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP/UDP TPROXY |
| OpenClash 0.48.002 | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| Nikki LuCI 1.27.0-r1，服务包 2026.12.12-r1 | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| HomeProxy `1790927939~fadaa67` | sing-box 1.14.10 | REDIRECT + TPROXY · system TUN |

<a id="其他内核与补测"></a>

## 其他代理内核

早期验证 · PassWall · ImmortalWrt 24.10.6 / 25.12.2

| 代理内核 | 版本 | 验证范围与限制 |
| --- | --- | --- |
| Hysteria2 | 2.13.0 | 故障阻断和恢复通过。 |
| Shadowsocks-Rust | 1.25.0 | 阻断和恢复通过。IPv6 代理需单独验证。 |
| NaiveProxy | 154.0.8037.49，包修订 r5；ImmortalWrt 25 包为 154.0.8037.49.5-r1 | HTTPS 和 QUIC 通过，不支持通用 UDP 转发。 |
| sing-box ShadowTLS v3 客户端 → 原生 ShadowTLS 服务端 | sing-box 1.14.4；shadow-tls 0.2.25 | TCP 代理、阻断和恢复通过。UDP 需单独验证。 |

<a id="适用限制"></a>

## 已知限制

- 直连流量也可能被阻断。使用 REDIRECT 时，需单独确认 IPv6 是否经过代理。
- 代理 IPv6 时，检查 PassWall 的 IPv6 TPROXY 设置。IPv6 UDP 需在 OpenClash 中启用，使用 HomeProxy 时需在当前固件上验证。
- 原生 ShadowTLS 客户端 0.2.25 尚未完成端到端验证。

[兼容范围与限制](COMPATIBILITY.zh-CN.md) · [检查保护是否生效](GUIDED-SETUP.zh-CN.md#verify) · [运行日志兼容说明](LOG_COMPATIBILITY.zh-CN.md)
