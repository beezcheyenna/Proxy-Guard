# Compatibility test matrix

[English](TEST-MATRIX.md) · [简体中文](TEST-MATRIX.zh-CN.md) · [日本語](TEST-MATRIX.ja.md) · [Русский](TEST-MATRIX.ru.md) · [فارسی](TEST-MATRIX.fa.md)

[Firmware and packages](#r8) · [Clients and cores](#clients) · [Fault protection](#recovery) · [Connection checks](#checks) · [Installation and upgrades](#install) · [Earlier versions](#history)

<a id="firmware-and-proxy-clients--210"></a>
<a id="210-r8--clients-and-cores"></a>
<a id="clients-and-cores-210-r8"></a>
<a id="test-scope-and-limitations"></a>
<a id="scope"></a>
<a id="limits"></a>
<a id="r8"></a>

## Proxy Guard 2.1.0 r8

The tests ran in isolated `x86_64` VMs. Physical routers and hardware flow offloading were outside their scope.

| Firmware | Package | Test coverage |
| --- | --- | --- |
| OpenWrt 24.10.8 · iStoreOS 24.10.8 (2026073111) | IPK `2.1.0-8` | Installation and upgrades, traffic blocking and recovery, connection checks, LuCI |
| OpenWrt 25.12.6 | APK `2.1.0-r8` | Test signature, installation and LuCI in five languages only |
| OpenWrt · iStoreOS · ImmortalWrt | IPK · APK | [Direct upgrade from 2.0.1 r2 on six firmware builds](#direct-upgrade) |

<a id="clients"></a>

### Clients and cores · IPK

| Client | Version | OpenWrt 24.10.8 | iStoreOS 24.10.8 (2026073111) |
| --- | --- | --- | --- |
| PassWall | 27.1.1-r1 | Xray 26.12.22 · sing-box 1.14.11 | Xray 26.12.22 · sing-box 1.14.11 |
| PassWall | 26.12.26-r1 | Xray 26.12.22 · sing-box 1.14.11 · Hysteria 2.14.0-r1 · NaiveProxy 154.0.8037.49-r5 | Xray 26.12.22 · sing-box 1.14.11 · sslocal 1.25.0-r1 |
| PassWall2 | 26.12.1-r1 | Xray 26.12.22 · sing-box 1.14.11 | Xray 26.12.22 |
| HomeProxy | `1790927939~fadaa67` | sing-box 1.14.11 | sing-box 1.14.11 |
| Nikki | 2026.12.12-r1 (LuCI 1.27.0-r1) | Mihomo 1.19.36 | Mihomo 1.19.36 |
| OpenClash | 0.48.002 | Clash Meta 1.19.36 | Clash Meta 1.19.36 |

<a id="passwall-2711-r1--reload-protection-enabled--disabled"></a>
<a id="passwall"></a>

### PassWall reloads

PassWall `27.1.1-r1` restored routing with [Reload Leak Protection](COMPATIBILITY.md#passwall-reload) both on and off. Upgrades started from `26.12.26-r1`.

| Firmware | Core | Mode | PassWall upgrade | PassWall cold start | fw4 reload | Routing after client restart | Routing after reboot |
| --- | --- | --- | --- | --- | --- | --- | --- |
| OpenWrt | Xray | TCP/UDP TPROXY | ✓ | — | ✓ | ✓ | — |
| OpenWrt | sing-box | TCP/UDP TPROXY | — | — | ✓ | ✓ | — |
| OpenWrt | sing-box | TCP REDIRECT + UDP TPROXY | — | ✓ | — | ✓ | — |
| iStoreOS | Xray | TCP/UDP TPROXY | — | ✓ | — | 20/20 | 3/3 |
| iStoreOS | Xray | TCP REDIRECT + UDP TPROXY | — | — | ✓ | ✓ | — |
| iStoreOS | sing-box | TCP REDIRECT + UDP TPROXY | ✓ | — | ✓ | ✓ | 3/3 |

In these PassWall configurations, REDIRECT routed IPv6 directly. When PassWall stopped, protection also blocked that direct traffic.

| Test | IPv4 TCP | IPv4 UDP | IPv6 TCP | IPv6 UDP |
| --- | --- | --- | --- | --- |
| TCP/UDP TPROXY | Proxy | Proxy | Proxy | Proxy |
| TCP REDIRECT + UDP TPROXY | Proxy | Proxy | Direct | Direct |
| Client stopped | Blocked | Blocked | Blocked | Blocked |
| TCP/UDP TPROXY · Restored | Proxy | Proxy | Proxy | Proxy |
| TCP REDIRECT + UDP TPROXY · Restored | Proxy | Proxy | Direct | Direct |

<a id="recovery"></a>

### Fault protection

**Process exits that triggered blocking in the tests** with [Monitor proxy client services](USER-GUIDE.md#process-exits) enabled

| Client | Core | OpenWrt 24.10.8 | iStoreOS 24.10.8 |
| --- | --- | --- | --- |
| PassWall 26.12.26-r1 | Xray | Core exit · Supervisor exit | Core exit · Supervisor exit |
| PassWall 26.12.26-r1 | sing-box | Core exit | Not tested |
| PassWall 26.12.26-r1 | Hysteria | Core exit · Supervisor exit | Not tested |
| PassWall 26.12.26-r1 | NaiveProxy | Core exit · Supervisor exit | Not tested |
| PassWall 26.12.26-r1 | sslocal | Not tested | Core exit · Supervisor exit |
| PassWall2 | Xray | Core exit · Supervisor exit | Core exit · Supervisor exit |
| PassWall2 | sing-box | Core exit · Supervisor exit | Not tested |
| OpenClash | Clash Meta | Core exit · Supervisor exit | Core exit · Supervisor exit |
| Nikki | Mihomo | Not tested | Core exit |
| HomeProxy | sing-box | Core exit | Supervisor exit |

<a id="nikki"></a>

**Nikki TUN interface on iStoreOS** with **Any service** selected and Mihomo running

| Event | Internet access |
| --- | --- |
| Unrelated interface change | Unchanged |
| Monitored TUN down | Blocked |
| TUN restored and verified | Allowed |

<a id="method"></a>

<a id="timing"></a>

<details>
<summary>2.1.0 r8 · Time to block after a process exit</summary>

Timing starts when `SIGKILL` is sent and ends when all four flows (TCP and UDP over IPv4 and IPv6) remain blocked. The 40 ms mark is for comparison only. Concurrent firewall updates can delay blocking. A result is inconclusive if the last successful packet was sent before 40 ms and sustained packet loss was first observed after 40 ms.

If only the remote node becomes unreachable, the process can keep running. In that case, [the check interval, timeouts and failure thresholds](USER-GUIDE.md#guide-options) affect how soon protection takes effect.

The three tables cover separate sets of trials.

**Time to block by CPU load · 493 trials**

OpenWrt 24.10.8 · iStoreOS 24.10.8

| Extra CPU tasks | Trials | ≤ 40 ms | > 40 ms | Inconclusive |
| --- | --- | --- | --- | --- |
| 0 | 329 | 329 | 0 | 0 |
| 3 | 32 | 31 | 0 | 1 |
| 6 | 132 | 131 | 0 | 1 |
| Total | 493 | 491 | 0 | 2 |

**Process exits and firewall updates under high CPU load · 172 trials**

OpenWrt 24.10.8 · PassWall2 26.12.1-r1 · sing-box 1.14.11 · TPROXY · 3 vCPU · 6 extra CPU tasks

| When the process exited | Trials | ≤ 40 ms | > 40 ms | Inconclusive |
| --- | --- | --- | --- | --- |
| Normal forwarding or a rule update with the socket left open | 64 | 64 | 0 | 0 |
| Just after permit renewal | 36 | 36 | 0 | 0 |
| While checking newly updated firewall rules | 48 | 48 | 0 | 0 |
| Another program wrote firewall rules and immediately closed its Netlink socket | 24 | 3 | 18 | 3 |

**How Netlink socket closure affects blocking time · 96 trials at the same load**

| External firewall operation (Netlink) | Trials | ≤ 40 ms | > 40 ms | Inconclusive |
| --- | --- | --- | --- | --- |
| No concurrent write | 12 | 12 | 0 | 0 |
| Keep the socket open after writing | 12 | 12 | 0 | 0 |
| Close about 120 ms after writing | 24 | 24 | 0 | 0 |
| Immediate close · CPU timing off | 24 | 3 | 15 | 6 |
| Immediate close · CPU timing on | 24 | 6 | 12 | 6 |
| Immediate close subtotal | 48 | 9 | 27 | 12 |

</details>

<a id="test-scope"></a>
<a id="checks"></a>

### Connection checks

These checks used local test servers in an isolated network. They do not measure public PGHB availability or latency.

| Test | OpenWrt 24.10.8 | iStoreOS 24.10.8 |
| --- | --- | --- |
| PGHB heartbeat and `/f` nonce verification | ✓ | ✓ |
| PGHB checks accept TLS 1.3 and reject TLS 1.2 | ✓ | ✓ |
| ECH negotiation, rejection and configuration changes | ✓ | ✓ |
| HTTP/2 and fallback to HTTP/1.1 | ✓ | ✓ |
| SOCKS5 authentication for heartbeat and diagnostics | ✓ | ✓ |
| Late UDP replies do not mask SOCKS5 refusals or incomplete replies | ✓ | ✓ |
| ECH cache reuse, expiry and refresh | ✓ | ✓ |
| PassWall and PassWall2 forwarding rule checks | ✓ | ✓ |
| Permit revoked before fw4 released its lock (successes/attempts) | 8/8 | 8/8 |

<a id="install"></a>

### Installation and upgrades

| Test | OpenWrt 24.10.8 | iStoreOS 24.10.8 |
| --- | --- | --- |
| Clean installation | ✓ | ✓ |
| Proxy Guard 2.1.0 r1 → r8 | ✓ | ✓ |
| Proxy Guard 2.1.0 r7 → r8 | ✓ | ✓ |
| Custom settings and timeout preserved on upgrade | ✓ | ✓ |
| LuCI status panel · 320 / 390 / 1440 px | No clipping or overflow | No clipping or overflow |

<a id="direct-upgrade"></a>

#### Direct upgrade from 2.0.1 r2 to 2.1.0 r8

| Firmware (`x86_64`) | IPK | APK |
| --- | --- | --- |
| OpenWrt | 24.10.8 | 25.12.7 |
| iStoreOS | 24.10.8 (2026073111) | 25.12.7 (2026122401) |
| ImmortalWrt | 24.10.7 | 25.12.2 |

All 33 completed upgrades (32 combinations, one repeat) preserved settings through reboot. Ten incomplete attempts are excluded.

On each build, upgrades were tested with Proxy Guard disabled, in **Monitor only** mode and in protection mode with traffic allowed. New connections may briefly fail during the upgrade. In all six tests with traffic allowed, connectivity returned automatically.

| Block active at upgrade | Tested on | Probes received / sent | Traffic resumed when |
| --- | --- | --- | --- |
| Temporary API block | All six builds | 0 / 10,723 | The block was lifted via the API |
| Failed HTTPS checks | All six builds | 0 / 8,728 | HTTPS checks passed again |
| Scheduled block | OpenWrt only (both builds) | 0 / 2,988 | The scheduled block ended |

Across 15 upgrades with blocking active, none of the 22,439 IPv4 and IPv6 probes (new TCP connections and UDP packets) reached the receiver while the package manager ran. The result covers only the sampled traffic.

On both ImmortalWrt builds, [flow offloading](COMPATIBILITY.md#requirements) was disabled for protection mode tests.

<a id="other-versions"></a>
<a id="history"></a>

## Earlier versions

<a id="firmware-and-proxy-clients--202"></a>
<a id="r23"></a>

<details>
<summary>2.0.2 r23 · Clients and cores</summary>

IPK `2.0.2-23` · `x86_64`

Clean install, upgrade from 2.0.2 r22, blocking after a process exit and recovery.

| Client | OpenWrt 24.10.8 | iStoreOS 24.10.8 (2026073111) |
| --- | --- | --- |
| PassWall | Xray · sing-box · Hysteria · NaiveProxy | Xray · sslocal |
| PassWall2 | Xray · sing-box | Xray |
| HomeProxy | sing-box | sing-box |
| Nikki | Mihomo | Mihomo |
| OpenClash | Clash Meta | Clash Meta |

</details>

<details>
<summary>2.0.2 r20 · HTTPS</summary>

| Connection method | Minimum TLS | ECH | HTTP/2 | HTTP/1.1 |
| --- | --- | --- | --- | --- |
| PGHB · `/` · `/f` | 1.3 | ✓ | ✓ | ✓ |
| PGHB · Exit IPv4 | 1.3 | ✓ | ✓ | ✓ |
| Third-party HTTPS | 1.2 | ✓ | ✓ | ✓ |
| Third-party HTTPS · Exit IPv4 | 1.2 | ✓ | ✓ | ✓ |

</details>

<a id="202-r1--routing-and-blocking"></a>
<a id="routing-and-blocking-202-r1"></a>
<a id="traffic"></a>

<details>
<summary>2.0.2 r1 · Routing, blocking and schedules</summary>

OpenWrt 25.12.7 · PassWall 26.12.26-r1 · Xray 26.12.22 · VLESS/TCP

In this PassWall configuration, IPv4 used the proxy and IPv6 went direct before protection took effect.

| Test | IPv4 TCP | IPv4 UDP | IPv6 TCP | IPv6 UDP |
| --- | --- | --- | --- | --- |
| Proxy healthy | Proxy | Proxy | Direct | Direct |
| Monitor only | Proxy | Proxy | Direct | Direct |
| Only IPv4 protected · fault | Blocked | Blocked | Direct | Direct |
| Only IPv6 protected · fault | Proxy | Proxy | Blocked | Blocked |
| Dual stack protected · fault | Blocked | Blocked | Blocked | Blocked |
| Service restored and verified | Proxy | Proxy | Direct | Direct |

**Internet access during a block, by protected device**

| Protected devices | Device A | Device B | LAN DNS | Router management |
| --- | --- | --- | --- | --- |
| Device A only | Blocked | Allowed | Allowed | Allowed |
| Device B only | Allowed | Blocked | — | — |

**Connection checks**

| Test | IPv4 TCP | IPv4 UDP | IPv6 TCP | IPv6 UDP |
| --- | --- | --- | --- | --- |
| Below failure threshold | Proxy | Proxy | Direct | Direct |
| Failure threshold reached | Blocked | Blocked | Blocked | Blocked |
| UDP checks enabled · UDP fails while HTTPS works | Blocked | Blocked | Blocked | Blocked |
| UDP checks enabled · the configured DNS server does not respond | Blocked | Blocked | Blocked | Blocked |
| Third-party HTTPS · enough targets respond | Proxy | Proxy | Direct | Direct |
| Third-party HTTPS · too few targets respond | Blocked | Blocked | Blocked | Blocked |
| Exit IPv4 mismatch | Blocked | Blocked | Blocked | Blocked |
| Backup lookup succeeds | Proxy | Proxy | Direct | Direct |
| Both lookups time out · permit valid | Proxy | Proxy | Direct | Direct |
| Both lookups time out · permit expired | Blocked | Blocked | Blocked | Blocked |
| Checks passed | Proxy | Proxy | Direct | Direct |

**Scheduled blocks**

| Test | IPv4 TCP | IPv4 UDP | IPv6 TCP | IPv6 UDP |
| --- | --- | --- | --- | --- |
| Before | Proxy | Proxy | Direct | Direct |
| Scheduled block active | Blocked | Blocked | Blocked | Blocked |
| Overnight block | Blocked | Blocked | Blocked | Blocked |
| Schedule ends · fault persists | Blocked | Blocked | Blocked | Blocked |
| Schedule ends · proxy healthy | Proxy | Proxy | Direct | Direct |

</details>

<a id="paths"></a>

<details>
<summary>2.0.1 r2 / 2.0.2 r1 · Traffic paths · x86_64</summary>

VLESS/TCP · Normal → Outage → Restored → Protection off

During the outage, protection blocked all four paths, including traffic that normally went direct. The original routes returned after recovery.

| Client | Core and mode | OpenWrt 24.10.8 | OpenWrt 25.12.7 | iStoreOS 24.10.8 | iStoreOS 25.12.7 | ImmortalWrt 24.10.7 | ImmortalWrt 25.12.2 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PassWall | Xray | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| PassWall | sing-box | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| PassWall2 | Xray | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| PassWall2 | sing-box | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Nikki | Mihomo | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| OpenClash | Mihomo | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| HomeProxy | sing-box · REDIRECT + TPROXY · `routing_port` empty | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| PassWall | Xray · TPROXY | — | ✓ | — | — | — | — |
| PassWall | sing-box · TPROXY | — | ✓ | — | — | — | — |
| Nikki | Mihomo · TUN | — | ✓ | — | — | — | — |
| OpenClash | Mihomo · TUN | — | ✓ | — | — | — | — |
| HomeProxy | sing-box · REDIRECT + TPROXY · Default port list | — | ✓ | — | — | — | — |
| HomeProxy | sing-box · TUN · `routing_port` empty | — | ✓ | — | — | — | — |

### Route before blocking

**Base configuration on all six firmware versions**

| Client · Core | IPv4 TCP | IPv4 UDP | IPv6 TCP | IPv6 UDP |
| --- | --- | --- | --- | --- |
| PassWall · Xray / sing-box | Proxy | Proxy | Direct | Direct |
| PassWall2 · Xray / sing-box | Proxy | Proxy | Proxy | Proxy |
| Nikki · Mihomo | Proxy | Proxy | Proxy | Proxy |
| OpenClash · Mihomo | Proxy | Proxy | Proxy | Proxy |
| HomeProxy · sing-box · REDIRECT + TPROXY · `routing_port` empty | Proxy | Proxy | Proxy | Proxy |

**OpenWrt 25.12.7 only**

| Client · Core | Configuration | IPv4 TCP | IPv4 UDP | IPv6 TCP | IPv6 UDP |
| --- | --- | --- | --- | --- | --- |
| PassWall · Xray / sing-box | TPROXY | Proxy | Proxy | Proxy | Proxy |
| Nikki · Mihomo | TUN | Proxy | Proxy | Proxy | Proxy |
| OpenClash · Mihomo | TUN | Proxy | Proxy | Proxy | Proxy |
| HomeProxy · sing-box | REDIRECT + TPROXY · Default port list | Proxy | Direct | Proxy | Direct |
| HomeProxy · sing-box | TUN · `routing_port` empty | Proxy | Proxy | Proxy | Proxy |

HomeProxy uses `routing_port` to select destination ports. With the default list, TCP 8443 went through the proxy and UDP 23456 went direct. With `routing_port` empty, both ports used the proxy.

**2.0.2 r1 · Messages delivered across 48 configurations**

Each cell covers two messages per configuration at that stage on that path (48 × 2 = 96).

| Delivered / sent | IPv4 TCP | IPv4 UDP | IPv6 TCP | IPv6 UDP |
| --- | --- | --- | --- | --- |
| Normal | 96/96 | 96/96 | 96/96 | 96/96 |
| Outage | 0/96 | 0/96 | 0/96 | 0/96 |
| Restored | 96/96 | 96/96 | 96/96 | 96/96 |
| Protection off | 96/96 | 96/96 | 96/96 | 96/96 |

</details>

<details>
<summary>2.0.1 r2 / 2.0.2 r1 · Sustained traffic, Ping and node switching</summary>

OpenWrt 25.12.7 · `x86_64` · PassWall 26.12.26-r1 · Xray 26.12.22 · VLESS/TCP

Traffic ran for 180 seconds per check method. Each cell shows successes / attempts.

| Proxy Guard | Check method | Via proxy | Direct | Persistent connections | HTTP 204 | DNS |
| --- | --- | --- | --- | --- | --- | --- |
| 2.0.1 r2 | PGHB | 376/376 | 376/376 | 740/740 | 112/112 | 112/112 |
| 2.0.1 r2 | Third-party HTTPS | 376/376 | 376/376 | 738/738 | 112/112 | 112/112 |
| 2.0.2 r1 | PGHB | 376/376 | 376/376 | 735/735 | 112/112 | 112/112 |
| 2.0.2 r1 | Third-party HTTPS | 376/376 | 376/376 | 739/739 | 112/112 | 112/112 |

**2.0.2 r1 · Ping replies / requests per IP family (identical for IPv4 and IPv6)**

| Ping | Destination | PGHB | Third-party HTTPS |
| --- | --- | --- | --- |
| Startup | Gateway | 91/91 | 90/90 |
| Startup | Internet | 69/91 | 69/90 |
| Steady state | Gateway | 205/205 | 205/205 |
| Steady state | Internet | 205/205 | 205/205 |

Before the first permit, 22 pings per IP family went unanswered with PGHB and 21 with third-party HTTPS. The gateway remained reachable. No replies were lost after access was allowed.

**2.0.2 r1 · Reboot, rollback and node switching**

| Event | Connectivity |
| --- | --- |
| Router reboot with the proxy unavailable | 31 of 35 checks fell entirely within the outage. No traffic passed on any of the four paths during those 31 checks. All four recovered. |
| Switch to Monitor only without confirming | Protection mode and startup protection were restored. Internet access resumed. |
| Switch between two subscription nodes | Brief interruption on restart. On each path, 45 of 59 messages followed the original route and 14 did not arrive. All four paths recovered. |

</details>

<details>
<summary>2.0.1 r2 / 2.0.2 r1 · Installation and upgrades · x86_64</summary>

OpenWrt 24.10.8 / 25.12.7 · iStoreOS 24.10.8 / 25.12.7 · ImmortalWrt 24.10.7 / 25.12.2

| Proxy Guard | Clean installation | Upgrade | Confirmed settings retained | Router reboot | Removal |
| --- | --- | --- | --- | --- | --- |
| 2.0.0 r8 → 2.0.1 r2 | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.1 r2 → 2.0.2 r1 | ✓ | ✓ | ✓ | ✓ | ✓ |

</details>

<a id="firmware-and-architectures--201"></a>
<a id="tested-environments"></a>
<a id="router-systems"></a>

<details>
<summary>2.0.1 r2 / 2.0.2 r1 · LuCI, ARM64 packages and proxy protocols</summary>

**Clean installation and LuCI in five languages · `x86_64`**

| Proxy Guard | Firmware | IPK | APK | Five LuCI languages |
| --- | --- | --- | --- | --- |
| 2.0.1 r2 | OpenWrt | 24.10.8 | 25.12.6 | ✓ |
| 2.0.1 r2 | iStoreOS | 24.10.8 (2026073111) | 25.12.6 (2026112721) | ✓ |
| 2.0.1 r2 | ImmortalWrt | 24.10.7 | 25.12.2 | ✓ |
| 2.0.2 r1 | OpenWrt | 24.10.8 | 25.12.7 | ✓ |
| 2.0.2 r1 | iStoreOS | 24.10.8 (2026073111) | 25.12.7 (2026122401) | ✓ |
| 2.0.2 r1 | ImmortalWrt | 24.10.7 | 25.12.2 | ✓ |

**ARM64 · QEMU · OpenWrt 24 (IPK) / 25 (APK)**

| Proxy Guard | Architecture | Clean installation | Loopback TLS | IPK · Upgrade | APK · Upgrade | Confirmed settings retained | Reboot and removal |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 2.0.1 r2 | aarch64_generic | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.1 r2 | aarch64_cortex-a53 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.1 r2 | aarch64_cortex-a72 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.1 r2 | aarch64_cortex-a76 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.2 r1 | aarch64_generic | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.2 r1 | aarch64_cortex-a53 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.2 r1 | aarch64_cortex-a72 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.2 r1 | aarch64_cortex-a76 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

**OpenWrt 24.10.8 · `x86_64` · Checks passed / total**

| Protocol | 2.0.1 r2 | 2.0.2 r1 |
| --- | --- | --- |
| Hysteria 2 | 33/33 | 33/33 |
| Shadowsocks | 33/33 | 33/33 |
| Naive TCP | 33/33 | 33/33 |
| Naive QUIC | 33/33 | 33/33 |
| Native ShadowTLS client | The client rejected the test certificate. End-to-end operation remains unverified. | No end-to-end result |

</details>

<a id="clients-cores-and-forwarding-modes--200"></a>
<a id="clients-cores-and-forwarding-modes"></a>

<details>
<summary>2.0.0 r7 · Forwarding modes and node switching · x86_64</summary>

| Client | Version | Core | Mode |
| --- | --- | --- | --- |
| PassWall | 26.12.13-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP REDIRECT + UDP TPROXY · TCP/UDP TPROXY |
| PassWall2 | 26.12.1-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP/UDP TPROXY |
| OpenClash | 0.48.002 | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| Nikki | 2026.12.12-r1 (LuCI 1.27.0-r1) | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| HomeProxy | `1790927939~fadaa67` | sing-box 1.14.10 | REDIRECT + TPROXY · system TUN |

| Test | Connectivity | Unexpected direct traffic |
| --- | --- | --- |
| Node A → B → A | Brief interruption | No bypass observed |
| Boot protection · proxy unavailable | Blocked | No bypass observed |

| HomeProxy · Failure threshold set to 3 | 2 of 3 | 3 of 3 | After a successful check |
| --- | --- | --- | --- |
| Internet access | Allowed | Blocked | Allowed |

</details>

<details>
<summary>2.0.0 r7 · Established connections · Scheduled blocks · API</summary>

**PassWall · Xray · OpenWrt 24 / iStoreOS 24**

| Delivered / sent | TCP | UDP |
| --- | --- | --- |
| Messages sent during the block | 0/16 | 0/16 |
| Queued data after recovery | 16/16 | 0/16 |
| New messages on the same socket | 336/336 | 336/336 |

The TCP messages sent during the block arrived only after access resumed.

**Scheduled blocks · iStoreOS 24 / 25**

| Stage | UDP | TCP + UDP | HTTP | Ping |
| --- | --- | --- | --- | --- |
| Before | 1220/1220 | 752/752 | 112/112 | 360/360 |
| Blocked | 0/1198 | 0/256 | 0/35 | 0/204 |
| After recovery | 1440/1440 | 912/912 | 137/137 | 438/438 |

| API request | Request A | Request B | Internet access |
| --- | --- | --- | --- |
| Retry with same ID and duration | Original expiry | Not applicable | Blocked |
| Cancel A while A and B overlap | Ended | Active | Blocked |
| Expires | Ended | Ended | Allowed |

</details>

<details>
<summary>2.0.0 r7 · LuCI and logs</summary>

| Action | OpenWrt 24 | OpenWrt 25 |
| --- | --- | --- |
| Keep new settings | New settings | New settings |
| Revert manually | Previous settings | Previous settings |
| Close page · timeout | Previous settings | Previous settings |
| Edit a port with two LuCI tabs open | Unsaved port retained | Unsaved port retained |
| Manual stop during apply | Remains stopped | Remains stopped |

| Port list | Result |
| --- | --- |
| 1 · 65535 | Accepted |
| 0 · 65536 · Negative numbers and fractions | Rejected |

| Test | Result |
| --- | --- |
| Test unsaved settings | Active settings unchanged |
| Log rotation | Entries stayed in order across the current and previous log files. |
| Malformed log records | Skipped |
| Clear logs | Checks and recovery history cleared |

</details>

<a id="luci-screenshots-in-102"></a>

<details>
<summary>1.0.2 · 24-hour test</summary>

OpenWrt 24.10.8 · PassWall · Xray

| Samples | Periods with no replies on all four paths | Periods with partial loss | Periods followed by recovery |
| --- | --- | --- | --- |
| 9,531 | 14 | 10 | 24/24 |

</details>

<a id="additional-proxy-cores"></a>
<a id="additional-cores-and-follow-up-tests"></a>

<details>
<summary>Earlier builds · PassWall · ImmortalWrt 24.10.6 / 25.12.2 · Other cores and protocols</summary>

| Core | Version | Scope and limits |
| --- | --- | --- |
| Hysteria2 | 2.13.0 | Blocking and recovery passed. |
| Shadowsocks-Rust | 1.25.0 | Blocking and recovery passed. Verify IPv6 proxying separately. |
| NaiveProxy | 154.0.8037.49-r5 / ImmortalWrt 25: 154.0.8037.49.5-r1 | HTTPS and QUIC passed. No general UDP relay. |
| sing-box ShadowTLS v3 → ShadowTLS | sing-box 1.14.4 / shadow-tls 0.2.25 | TCP proxying, blocking and recovery passed. Verify UDP separately. |

</details>

## IPv6 settings

Check IPv6 TPROXY in PassWall. For IPv6 UDP, enable it in OpenClash or test it on your firmware if using HomeProxy.

[Compatibility and limits](COMPATIBILITY.md) · [Check that protection works](GUIDED-SETUP.md#verify) · [Runtime log compatibility](LOG_COMPATIBILITY.md)

[Test scripts](https://github.com/beezcheyenna/Proxy-Guard/tree/main/tests) (4,402 files)
