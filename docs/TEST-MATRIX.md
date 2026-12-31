# Compatibility test matrix

[English](TEST-MATRIX.md) · [简体中文](TEST-MATRIX.zh-CN.md) · [日本語](TEST-MATRIX.ja.md) · [Русский](TEST-MATRIX.ru.md) · [فارسی](TEST-MATRIX.fa.md)

<a id="r23"></a>

## Firmware and proxy clients · 2.0.2

The combinations below were tested on `x86_64` virtual machines with IPK `2.0.2-23`. Coverage included clean installation, upgrading from `2.0.2 r22` to `r23`, blocking Internet access after a proxy process exited and restoring access. APK packages, other architectures and physical routers were not tested for this version.

| Client | OpenWrt 24.10.8 | iStoreOS 24.10.8 (2026073111) |
| --- | --- | --- |
| PassWall | Xray · sing-box · Hysteria · NaiveProxy | Xray · sslocal |
| PassWall2 | Xray · sing-box | Xray |
| HomeProxy | sing-box | sing-box |
| Nikki | Mihomo | Mihomo |
| OpenClash | Clash Meta | Clash Meta |

<a id="tested-environments"></a>
<a id="router-systems"></a>

## Firmware and architectures · 2.0.1

Clean installation and LuCI layout were checked on the six `x86_64` virtual machines below, in all five languages. Follow-up checks of LuCI fixes covered OpenWrt 25.12.6 (Bootstrap) and iStoreOS 24.10.8 (Argon).

- **IPK** `2.0.1-2` — OpenWrt 24.10.8 · ImmortalWrt 24.10.7 · iStoreOS 24.10.8-2026073111
- **APK** `2.0.1-r2` — OpenWrt 25.12.6 · ImmortalWrt 25.12.2 · iStoreOS 25.12.6-2026112721
- **Upgrades** — OpenWrt 24.10.8 and 25.12.6 retained confirmed settings across both upgrades, `2.0.0 r10 → 2.0.1 r1` and `2.0.1 r1 → 2.0.1 r2`.
- **HTTPS** — Tests with local servers covered PGHB heartbeats, detailed diagnostics, certificate checks and timeouts. They did not use the public PGHB service.
- **ARM64** — Tests of the generic, Cortex-A53, A72 and A76 packages covered TLS negotiation in the native module only.

<a id="clients-cores-and-forwarding-modes"></a>

## Clients, cores, and forwarding modes · 2.0.0

The configurations below passed blocking and recovery tests on `x86_64` with Proxy Guard 2.0.0 r7. Tests on 2.0.0 r10 covered selected failures and recovery with all five clients.

| Client version | Core | Mode |
| --- | --- | --- |
| PassWall 26.12.13-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP REDIRECT + UDP TPROXY · TCP/UDP TPROXY |
| PassWall2 26.12.1-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP/UDP TPROXY |
| OpenClash 0.48.002 | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| Nikki LuCI 1.27.0-r1 / Nikki 2026.12.12-r1 | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| HomeProxy `1790927939~fadaa67` | sing-box 1.14.10 | REDIRECT + TPROXY · system TUN |

<a id="additional-cores-and-follow-up-tests"></a>

### Additional proxy cores

Earlier tests · PassWall on ImmortalWrt 24.10.6 and 25.12.2

| Core | Version | Scope and limits |
| --- | --- | --- |
| Hysteria2 | 2.13.0 | Blocking and recovery passed. |
| Shadowsocks-Rust | 1.25.0 | Blocking and recovery passed. Verify IPv6 proxying separately. |
| NaiveProxy | 154.0.8037.49-r5 / ImmortalWrt 25: 154.0.8037.49.5-r1 | HTTPS and QUIC passed. No general UDP relay. |
| sing-box ShadowTLS v3 → ShadowTLS | sing-box 1.14.4 / shadow-tls 0.2.25 | TCP proxying, blocking and recovery passed. Verify UDP separately. |

<a id="luci-screenshots-in-102"></a>
<a id="limits"></a>

## Test scope and limitations

- Blocking can also affect direct traffic. Verify IPv6 proxying separately with REDIRECT.
- Check IPv6 TPROXY in PassWall. For IPv6 UDP, enable it in OpenClash or test it on your firmware if using HomeProxy.
- End-to-end verification of the native ShadowTLS client 0.2.25 is incomplete.

[Compatibility and limits](COMPATIBILITY.md) · [Check that protection works](GUIDED-SETUP.md#verify) · [Runtime log compatibility](LOG_COMPATIBILITY.md)
