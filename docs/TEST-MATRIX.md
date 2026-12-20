# Compatibility test matrix

[English](TEST-MATRIX.md) · [简体中文](TEST-MATRIX.zh-CN.md) · [日本語](TEST-MATRIX.ja.md) · [Русский](TEST-MATRIX.ru.md) · [فارسی](TEST-MATRIX.fa.md)

These results come from `x86_64` virtual machines and may vary with hardware, firmware and network configuration.

<a id="tested-environments"></a>
<a id="router-systems"></a>

## Tested firmware

- **IPK** — OpenWrt 24.10.8 · ImmortalWrt 24.10.7 · iStoreOS 24.10.8-2026073111
- **APK** — OpenWrt 25.12.6 · ImmortalWrt 25.12.2 · iStoreOS 25.12.6-2026112721

## Clients, cores, and forwarding modes

Tests used Proxy Guard `2.0.0-7` (IPK) and `2.0.0-r7` (APK). The configurations below passed blocking and recovery checks.

| Client version | Core | Mode |
| --- | --- | --- |
| PassWall 26.12.13-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP REDIRECT + UDP TPROXY · TCP/UDP TPROXY |
| PassWall2 26.12.1-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP/UDP TPROXY |
| OpenClash 0.48.002 | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| Nikki LuCI 1.27.0-r1 / Nikki 2026.12.12-r1 | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| HomeProxy `1790927939~fadaa67` | sing-box 1.14.10 | REDIRECT + TPROXY · system TUN |

<a id="additional-cores-and-follow-up-tests"></a>

## Additional proxy cores

Earlier tests · PassWall on ImmortalWrt 24.10.6 and 25.12.2

| Core | Version | Scope and limits |
| --- | --- | --- |
| Hysteria2 | 2.13.0 | Blocking and recovery passed. |
| Shadowsocks-Rust | 1.25.0 | Blocking and recovery passed. Verify IPv6 proxying separately. |
| NaiveProxy | 154.0.8037.49-r5 / ImmortalWrt 25: 154.0.8037.49.5-r1 | HTTPS and QUIC passed. No general UDP relay. |
| sing-box ShadowTLS v3 → ShadowTLS | sing-box 1.14.4 / shadow-tls 0.2.25 | TCP proxying, blocking and recovery passed. Verify UDP separately. |

<a id="luci-screenshots-in-102"></a>
<a id="limits"></a>

## Known limitations

- Blocking can also affect direct traffic. Verify IPv6 proxying separately with REDIRECT.
- Check IPv6 TPROXY in PassWall. For IPv6 UDP, enable it in OpenClash or test it on your firmware if using HomeProxy.
- End-to-end verification of the native ShadowTLS client 0.2.25 is incomplete.

[Compatibility and limits](COMPATIBILITY.md) · [Check that protection works](GUIDED-SETUP.md#verify) · [Runtime log compatibility](LOG_COMPATIBILITY.md)
