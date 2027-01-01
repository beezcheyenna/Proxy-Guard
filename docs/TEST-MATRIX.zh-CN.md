# 兼容性测试矩阵

[English](TEST-MATRIX.md) · [简体中文](TEST-MATRIX.zh-CN.md) · [日本語](TEST-MATRIX.ja.md) · [Русский](TEST-MATRIX.ru.md) · [فارسی](TEST-MATRIX.fa.md)

[固件与安装包](#r8) · [客户端与内核](#clients) · [故障阻断](#recovery) · [连接检测](#checks) · [安装与升级](#install) · [历史版本](#history)

<a id="固件与代理客户端--210"></a>
<a id="210-r8--客户端与内核"></a>
<a id="客户端与内核210-r8"></a>
<a id="适用限制"></a>
<a id="验证范围与限制"></a>
<a id="适用范围"></a>
<a id="limits"></a>
<a id="r8"></a>

## Proxy Guard 2.1.0 r8

测试环境为 `x86_64` 隔离虚拟机，未覆盖实体路由器和硬件流量卸载。

| 固件 | 安装包 | 实测项目 |
| --- | --- | --- |
| OpenWrt 24.10.8 · iStoreOS 24.10.8 (2026073111) | IPK `2.1.0-8` | 安装与升级、故障阻断与恢复、连接检测、LuCI 界面 |
| OpenWrt 25.12.6 | APK `2.1.0-r8` | 仅验证测试签名、安装和 LuCI 五语显示 |
| OpenWrt · iStoreOS · ImmortalWrt | IPK · APK | [从 2.0.1 r2 直接升级（六套固件）](#direct-upgrade) |

<a id="clients"></a>

### 客户端与内核 · IPK

| 客户端 | 版本 | OpenWrt 24.10.8 | iStoreOS 24.10.8 (2026073111) |
| --- | --- | --- | --- |
| PassWall | 27.1.1-r1 | Xray 26.12.22 · sing-box 1.14.11 | Xray 26.12.22 · sing-box 1.14.11 |
| PassWall | 26.12.26-r1 | Xray 26.12.22 · sing-box 1.14.11 · Hysteria 2.14.0-r1 · NaiveProxy 154.0.8037.49-r5 | Xray 26.12.22 · sing-box 1.14.11 · sslocal 1.25.0-r1 |
| PassWall2 | 26.12.1-r1 | Xray 26.12.22 · sing-box 1.14.11 | Xray 26.12.22 |
| HomeProxy | `1790927939~fadaa67` | sing-box 1.14.11 | sing-box 1.14.11 |
| Nikki | 2026.12.12-r1 (LuCI 1.27.0-r1) | Mihomo 1.19.36 | Mihomo 1.19.36 |
| OpenClash | 0.48.002 | Clash Meta 1.19.36 | Clash Meta 1.19.36 |

<a id="passwall-2711-r1--重载防泄漏--开--关"></a>
<a id="passwall"></a>

### PassWall 重载保护

PassWall `27.1.1-r1` 开启或关闭[「重载防泄漏」](COMPATIBILITY.zh-CN.md#passwall-reload)后，分流均能恢复。升级前的版本为 `26.12.26-r1`。

| 固件 | 内核 | 转发模式 | PassWall 升级 | PassWall 冷启动 | fw4 重载 | 客户端重启后恢复分流 | 整机重启后恢复分流 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| OpenWrt | Xray | TCP/UDP TPROXY | ✓ | — | ✓ | ✓ | — |
| OpenWrt | sing-box | TCP/UDP TPROXY | — | — | ✓ | ✓ | — |
| OpenWrt | sing-box | TCP REDIRECT + UDP TPROXY | — | ✓ | — | ✓ | — |
| iStoreOS | Xray | TCP/UDP TPROXY | — | ✓ | — | 20/20 | 3/3 |
| iStoreOS | Xray | TCP REDIRECT + UDP TPROXY | — | — | ✓ | ✓ | — |
| iStoreOS | sing-box | TCP REDIRECT + UDP TPROXY | ✓ | — | ✓ | ✓ | 3/3 |

这组 PassWall 配置中，REDIRECT 模式下的 IPv6 原本直连。PassWall 停止后，这部分流量也被阻断。

| 测试项 | IPv4 TCP | IPv4 UDP | IPv6 TCP | IPv6 UDP |
| --- | --- | --- | --- | --- |
| TCP/UDP TPROXY | 代理 | 代理 | 代理 | 代理 |
| TCP REDIRECT + UDP TPROXY | 代理 | 代理 | 直连 | 直连 |
| 客户端停服 | 阻断 | 阻断 | 阻断 | 阻断 |
| TCP/UDP TPROXY · 恢复 | 代理 | 代理 | 代理 | 代理 |
| TCP REDIRECT + UDP TPROXY · 恢复 | 代理 | 代理 | 直连 | 直连 |

<a id="recovery"></a>

### 故障阻断

**实测阻断触发条件**（已启用[「监视代理客户端服务」](USER-GUIDE.zh-CN.md#process-exits)）

| 客户端 | 内核 | OpenWrt 24.10.8 | iStoreOS 24.10.8 |
| --- | --- | --- | --- |
| PassWall 26.12.26-r1 | Xray | 核心退出 · 管理进程退出 | 核心退出 · 管理进程退出 |
| PassWall 26.12.26-r1 | sing-box | 核心退出 | 未测 |
| PassWall 26.12.26-r1 | Hysteria | 核心退出 · 管理进程退出 | 未测 |
| PassWall 26.12.26-r1 | NaiveProxy | 核心退出 · 管理进程退出 | 未测 |
| PassWall 26.12.26-r1 | sslocal | 未测 | 核心退出 · 管理进程退出 |
| PassWall2 | Xray | 核心退出 · 管理进程退出 | 核心退出 · 管理进程退出 |
| PassWall2 | sing-box | 核心退出 · 管理进程退出 | 未测 |
| OpenClash | Clash Meta | 核心退出 · 管理进程退出 | 核心退出 · 管理进程退出 |
| Nikki | Mihomo | 未测 | 核心退出 |
| HomeProxy | sing-box | 核心退出 | 管理进程退出 |

<a id="nikki"></a>

**Nikki 的 TUN 接口**（iStoreOS，触发条件为「任一服务」，Mihomo 保持运行）

| 触发条件 | 外网 |
| --- | --- |
| 无关接口变化 | 不变 |
| 受监视的 TUN 关闭 | 阻断 |
| TUN 恢复并通过核验 | 放行 |

<a id="method"></a>

<a id="timing"></a>

<details>
<summary>2.1.0 r8 · 代理进程退出后的断流时间</summary>

从发出 `SIGKILL` 开始计时，直到 IPv4 和 IPv6 上的 TCP、UDP 流量均持续中断。40 ms 仅供对照。其他程序同时更新防火墙时，阻断可能延迟。若断流前后的采样跨过 40 ms，就无法判定是否在 40 ms 内完成阻断。

远端节点失联时，本地进程可能仍在运行。此时阻断时间还取决于[检测间隔、请求超时和失败阈值](USER-GUIDE.zh-CN.md#guide-options)。

以下三组数据互不重叠。

**不同 CPU 负载下的断流时间 · 493 次**

OpenWrt 24.10.8 · iStoreOS 24.10.8

| 额外 CPU 计算任务数 | 次数 | ≤ 40 ms | > 40 ms | 无法判定 |
| --- | --- | --- | --- | --- |
| 0 | 329 | 329 | 0 | 0 |
| 3 | 32 | 31 | 0 | 1 |
| 6 | 132 | 131 | 0 | 1 |
| 合计 | 493 | 491 | 0 | 2 |

**高负载下的进程退出与防火墙更新 · 172 次**

OpenWrt 24.10.8 · PassWall2 26.12.1-r1 · sing-box 1.14.11 · TPROXY · 3 vCPU · 6 个额外计算任务

| 进程退出时的情况 | 次数 | ≤ 40 ms | > 40 ms | 无法判定 |
| --- | --- | --- | --- | --- |
| 正常转发，或规则写入后保持连接 | 64 | 64 | 0 | 0 |
| 联网许可刚续期 | 36 | 36 | 0 | 0 |
| 核验刚更新的防火墙规则时 | 48 | 48 | 0 | 0 |
| 其他程序写入防火墙规则后立即关闭 Netlink 套接字 | 24 | 3 | 18 | 3 |

**Netlink 套接字关闭时机对断流的影响 · 同等负载下 96 次**

| 其他程序的防火墙操作（Netlink） | 次数 | ≤ 40 ms | > 40 ms | 无法判定 |
| --- | --- | --- | --- | --- |
| 无其他程序写入 | 12 | 12 | 0 | 0 |
| 写入后保持套接字打开 | 12 | 12 | 0 | 0 |
| 写入约 120 ms 后关闭 | 24 | 24 | 0 | 0 |
| 写入后立即关闭 · 未记录 CPU 耗时 | 24 | 3 | 15 | 6 |
| 写入后立即关闭 · 记录 CPU 耗时 | 24 | 6 | 12 | 6 |
| 立即关闭小计 | 48 | 9 | 27 | 12 |

</details>

<a id="验证范围"></a>
<a id="checks"></a>

### 连接检测

以下检测使用隔离网络中的本地测试服务，结果不代表公网 PGHB 的可用性或延迟。

| 测试项 | OpenWrt 24.10.8 | iStoreOS 24.10.8 |
| --- | --- | --- |
| PGHB 心跳与 `/f` 诊断随机数校验 | ✓ | ✓ |
| PGHB 检测接受 TLS 1.3，拒绝 TLS 1.2 | ✓ | ✓ |
| ECH 协商、服务端拒绝与配置变更 | ✓ | ✓ |
| HTTP/2 协商与 HTTP/1.1 回退 | ✓ | ✓ |
| 心跳和详细诊断的 SOCKS5 认证 | ✓ | ✓ |
| UDP 回包迟到时仍能识别 SOCKS5 拒绝或响应不完整 | ✓ | ✓ |
| ECH 配置缓存复用、过期与重新查询 | ✓ | ✓ |
| PassWall 与 PassWall2 转发规则核验 | ✓ | ✓ |
| fw4 释放锁前撤销联网许可（成功次数/总次数） | 8/8 | 8/8 |

<a id="install"></a>

### 安装与升级

| 测试项 | OpenWrt 24.10.8 | iStoreOS 24.10.8 |
| --- | --- | --- |
| 全新安装 | ✓ | ✓ |
| Proxy Guard 2.1.0 r1 → r8 | ✓ | ✓ |
| Proxy Guard 2.1.0 r7 → r8 | ✓ | ✓ |
| 升级后保留自定义配置和超时值 | ✓ | ✓ |
| LuCI 状态面板 · 320 / 390 / 1440 px | 无裁切或溢出 | 无裁切或溢出 |

<a id="direct-upgrade"></a>

#### 从 2.0.1 r2 直接升级到 2.1.0 r8

| 固件 (`x86_64`) | IPK | APK |
| --- | --- | --- |
| OpenWrt | 24.10.8 | 25.12.7 |
| iStoreOS | 24.10.8 (2026073111) | 25.12.7 (2026122401) |
| ImmortalWrt | 24.10.7 | 25.12.2 |

33 次直升（32 种组合，含 1 次重复）均在重启后保留了原配置。另有 10 次尝试未完成，未计入结果。

六套固件均在插件停用、仅监测和保护模式正常放行三种状态下完成了升级。升级期间可能暂时无法建立新连接，六次放行测试中均自动恢复。

| 升级前已生效的阻断 | 实测范围 | 探测包接收数 / 发送数 | 恢复放行的条件 |
| --- | --- | --- | --- |
| API 限时断网 | 全部六套 | 0 / 10,723 | 通过 API 解除阻断 |
| HTTPS 检测失败 | 全部六套 | 0 / 8,728 | HTTPS 检测恢复正常 |
| 定时断网 | 仅两版 OpenWrt | 0 / 2,988 | 到达设定的结束时间 |

阻断生效时共升级 15 次。安装命令执行期间发送的 22,439 个 IPv4 和 IPv6 探测包（TCP 新连接和 UDP）均未到达接收端。结果仅限于这些探测包。

两版 ImmortalWrt 在测试保护模式前均已关闭[流量卸载](COMPATIBILITY.zh-CN.md#requirements)。

<a id="其他版本"></a>
<a id="history"></a>

## 历史版本

<a id="固件与代理客户端--202"></a>
<a id="r23"></a>

<details>
<summary>2.0.2 r23 · 客户端与内核</summary>

IPK `2.0.2-23` · `x86_64`

全新安装、从 2.0.2 r22 升级、代理进程退出后的阻断与恢复。

| 客户端 | OpenWrt 24.10.8 | iStoreOS 24.10.8 (2026073111) |
| --- | --- | --- |
| PassWall | Xray · sing-box · Hysteria · NaiveProxy | Xray · sslocal |
| PassWall2 | Xray · sing-box | Xray |
| HomeProxy | sing-box | sing-box |
| Nikki | Mihomo | Mihomo |
| OpenClash | Clash Meta | Clash Meta |

</details>

<details>
<summary>2.0.2 r20 · HTTPS</summary>

| 检测方式 | 最低 TLS 版本 | ECH | HTTP/2 | HTTP/1.1 |
| --- | --- | --- | --- | --- |
| PGHB · `/` · `/f` | 1.3 | ✓ | ✓ | ✓ |
| PGHB · 出口 IPv4 | 1.3 | ✓ | ✓ | ✓ |
| 第三方 HTTPS | 1.2 | ✓ | ✓ | ✓ |
| 第三方 HTTPS · 出口 IPv4 | 1.2 | ✓ | ✓ | ✓ |

</details>

<a id="202-r1--分流与阻断"></a>
<a id="分流与阻断202-r1"></a>
<a id="traffic"></a>

<details>
<summary>2.0.2 r1 · 分流、故障阻断与定时断网</summary>

OpenWrt 25.12.7 · PassWall 26.12.26-r1 · Xray 26.12.22 · VLESS/TCP

这组 PassWall 配置原本让 IPv4 走代理、IPv6 直连。

| 测试项 | IPv4 TCP | IPv4 UDP | IPv6 TCP | IPv6 UDP |
| --- | --- | --- | --- | --- |
| 代理正常 | 代理 | 代理 | 直连 | 直连 |
| 仅监测 | 代理 | 代理 | 直连 | 直连 |
| 仅保护 IPv4 · 故障 | 阻断 | 阻断 | 直连 | 直连 |
| 仅保护 IPv6 · 故障 | 代理 | 代理 | 阻断 | 阻断 |
| 双栈保护 · 故障 | 阻断 | 阻断 | 阻断 | 阻断 |
| 服务恢复并通过核验 | 代理 | 代理 | 直连 | 直连 |

**阻断生效时，两台设备的访问情况**

| 保护范围 | 设备 A | 设备 B | LAN DNS | 路由器管理页 |
| --- | --- | --- | --- | --- |
| 仅设备 A | 阻断 | 放行 | 放行 | 放行 |
| 仅设备 B | 放行 | 阻断 | — | — |

**连接检测**

| 测试项 | IPv4 TCP | IPv4 UDP | IPv6 TCP | IPv6 UDP |
| --- | --- | --- | --- | --- |
| 未达到连续失败次数 | 代理 | 代理 | 直连 | 直连 |
| 达到连续失败次数 | 阻断 | 阻断 | 阻断 | 阻断 |
| 已启用 UDP 检测 · UDP 失败，HTTPS 正常 | 阻断 | 阻断 | 阻断 | 阻断 |
| 已启用 UDP 检测 · 指定的 DNS 服务器无响应 | 阻断 | 阻断 | 阻断 | 阻断 |
| 第三方 HTTPS · 达到成功数 | 代理 | 代理 | 直连 | 直连 |
| 第三方 HTTPS · 成功数不足 | 阻断 | 阻断 | 阻断 | 阻断 |
| 出口 IPv4 不匹配 | 阻断 | 阻断 | 阻断 | 阻断 |
| 出口 IPv4 备用查询成功 | 代理 | 代理 | 直连 | 直连 |
| 主备查询超时 · 许可有效 | 代理 | 代理 | 直连 | 直连 |
| 主备查询超时 · 许可到期 | 阻断 | 阻断 | 阻断 | 阻断 |
| 核验通过 | 代理 | 代理 | 直连 | 直连 |

**定时断网**

| 测试项 | IPv4 TCP | IPv4 UDP | IPv6 TCP | IPv6 UDP |
| --- | --- | --- | --- | --- |
| 阻断前 | 代理 | 代理 | 直连 | 直连 |
| 定时断网生效 | 阻断 | 阻断 | 阻断 | 阻断 |
| 跨夜定时断网 | 阻断 | 阻断 | 阻断 | 阻断 |
| 时段结束 · 故障未解除 | 阻断 | 阻断 | 阻断 | 阻断 |
| 时段结束 · 代理正常 | 代理 | 代理 | 直连 | 直连 |

</details>

<a id="paths"></a>

<details>
<summary>2.0.1 r2 / 2.0.2 r1 · 转发路径 · x86_64</summary>

VLESS/TCP · 正常 → 故障 → 恢复 → 保护关闭

故障期间，原本走代理和直连的流量都被阻断。恢复后，四条路径均按原规则分流。

| 客户端 | 内核与模式 | OpenWrt 24.10.8 | OpenWrt 25.12.7 | iStoreOS 24.10.8 | iStoreOS 25.12.7 | ImmortalWrt 24.10.7 | ImmortalWrt 25.12.2 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PassWall | Xray | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| PassWall | sing-box | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| PassWall2 | Xray | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| PassWall2 | sing-box | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Nikki | Mihomo | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| OpenClash | Mihomo | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| HomeProxy | sing-box · REDIRECT + TPROXY · `routing_port` 留空 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| PassWall | Xray · TPROXY | — | ✓ | — | — | — | — |
| PassWall | sing-box · TPROXY | — | ✓ | — | — | — | — |
| Nikki | Mihomo · TUN | — | ✓ | — | — | — | — |
| OpenClash | Mihomo · TUN | — | ✓ | — | — | — | — |
| HomeProxy | sing-box · REDIRECT + TPROXY · 默认端口列表 | — | ✓ | — | — | — | — |
| HomeProxy | sing-box · TUN · `routing_port` 留空 | — | ✓ | — | — | — | — |

### 阻断前的实际路径

**六套固件的基础配置**

| 客户端 · 内核 | IPv4 TCP | IPv4 UDP | IPv6 TCP | IPv6 UDP |
| --- | --- | --- | --- | --- |
| PassWall · Xray / sing-box | 代理 | 代理 | 直连 | 直连 |
| PassWall2 · Xray / sing-box | 代理 | 代理 | 代理 | 代理 |
| Nikki · Mihomo | 代理 | 代理 | 代理 | 代理 |
| OpenClash · Mihomo | 代理 | 代理 | 代理 | 代理 |
| HomeProxy · sing-box · REDIRECT + TPROXY · `routing_port` 留空 | 代理 | 代理 | 代理 | 代理 |

**仅 OpenWrt 25.12.7**

| 客户端 · 内核 | 配置 | IPv4 TCP | IPv4 UDP | IPv6 TCP | IPv6 UDP |
| --- | --- | --- | --- | --- | --- |
| PassWall · Xray / sing-box | TPROXY | 代理 | 代理 | 代理 | 代理 |
| Nikki · Mihomo | TUN | 代理 | 代理 | 代理 | 代理 |
| OpenClash · Mihomo | TUN | 代理 | 代理 | 代理 | 代理 |
| HomeProxy · sing-box | REDIRECT + TPROXY · 默认端口列表 | 代理 | 直连 | 代理 | 直连 |
| HomeProxy · sing-box | TUN · `routing_port` 留空 | 代理 | 代理 | 代理 | 代理 |

HomeProxy 按 `routing_port` 选择要代理的目标端口。默认列表包含 TCP 测试端口 8443，未包含 UDP 测试端口 23456，因此只有后者直连。清空 `routing_port` 后，两个端口的流量都走代理。

**2.0.2 r1 · 48 种组合的消息送达情况**

每个阶段，每种组合在每条路径上发送 2 条消息。表中每格汇总 48 种组合，共 96 条。

| 送达 / 发送 | IPv4 TCP | IPv4 UDP | IPv6 TCP | IPv6 UDP |
| --- | --- | --- | --- | --- |
| 正常 | 96/96 | 96/96 | 96/96 | 96/96 |
| 故障 | 0/96 | 0/96 | 0/96 | 0/96 |
| 恢复 | 96/96 | 96/96 | 96/96 | 96/96 |
| 保护关闭 | 96/96 | 96/96 | 96/96 | 96/96 |

</details>

<details>
<summary>2.0.1 r2 / 2.0.2 r1 · 持续流量、Ping 与节点切换</summary>

OpenWrt 25.12.7 · `x86_64` · PassWall 26.12.26-r1 · Xray 26.12.22 · VLESS/TCP

每种检测方式下持续收发流量 180 秒，表中列出成功次数 / 总次数。

| Proxy Guard | 检测方式 | 代理收发 | 直连收发 | 长连接检查 | HTTP 204 | DNS |
| --- | --- | --- | --- | --- | --- | --- |
| 2.0.1 r2 | PGHB | 376/376 | 376/376 | 740/740 | 112/112 | 112/112 |
| 2.0.1 r2 | 第三方 HTTPS | 376/376 | 376/376 | 738/738 | 112/112 | 112/112 |
| 2.0.2 r1 | PGHB | 376/376 | 376/376 | 735/735 | 112/112 | 112/112 |
| 2.0.2 r1 | 第三方 HTTPS | 376/376 | 376/376 | 739/739 | 112/112 | 112/112 |

**2.0.2 r1 · Ping 回应数 / 发送数（IPv4、IPv6 分别统计，结果相同）**

| Ping | 目标 | PGHB | 第三方 HTTPS |
| --- | --- | --- | --- |
| 启动阶段 | 网关 | 91/91 | 90/90 |
| 启动阶段 | 外网 | 69/91 | 69/90 |
| 稳定联网后 | 网关 | 205/205 | 205/205 |
| 稳定联网后 | 外网 | 205/205 | 205/205 |

首次放行前，PGHB 组的 IPv4 和 IPv6 外网 Ping 各有 22 次未响应，第三方 HTTPS 组各有 21 次。网关始终可达，放行后未再丢包。

**2.0.2 r1 · 重启、配置回退与节点切换**

| 触发场景 | 联网情况 |
| --- | --- |
| 重启路由器，代理暂不可用 | 35 轮中有 31 轮完全处于故障期，四条路径均无流量通过。代理恢复后四路均可用。 |
| 切换到「仅监测」后未确认 | 自动回退到保护模式，开机保护保持启用，外网恢复放行。 |
| 在两个订阅节点间切换 | 客户端重启时短暂中断。每条路径发送 59 条消息，45 条按原路径送达，14 条未送达。四路均恢复。 |

</details>

<details>
<summary>2.0.1 r2 / 2.0.2 r1 · 安装与升级 · x86_64</summary>

OpenWrt 24.10.8 / 25.12.7 · iStoreOS 24.10.8 / 25.12.7 · ImmortalWrt 24.10.7 / 25.12.2

| Proxy Guard | 全新安装 | 升级 | 已确认配置保留 | 整机重启 | 卸载 |
| --- | --- | --- | --- | --- | --- |
| 2.0.0 r8 → 2.0.1 r2 | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.1 r2 → 2.0.2 r1 | ✓ | ✓ | ✓ | ✓ | ✓ |

</details>

<a id="固件与架构--201"></a>
<a id="已验证环境"></a>

<details>
<summary>2.0.1 r2 / 2.0.2 r1 · LuCI、ARM64 安装包与代理协议</summary>

**全新安装与 LuCI 五语显示 · `x86_64`**

| Proxy Guard | 固件 | IPK | APK | 五语 LuCI |
| --- | --- | --- | --- | --- |
| 2.0.1 r2 | OpenWrt | 24.10.8 | 25.12.6 | ✓ |
| 2.0.1 r2 | iStoreOS | 24.10.8 (2026073111) | 25.12.6 (2026112721) | ✓ |
| 2.0.1 r2 | ImmortalWrt | 24.10.7 | 25.12.2 | ✓ |
| 2.0.2 r1 | OpenWrt | 24.10.8 | 25.12.7 | ✓ |
| 2.0.2 r1 | iStoreOS | 24.10.8 (2026073111) | 25.12.7 (2026122401) | ✓ |
| 2.0.2 r1 | ImmortalWrt | 24.10.7 | 25.12.2 | ✓ |

**ARM64 · QEMU · OpenWrt 24 (IPK) / 25 (APK)**

| Proxy Guard | 架构 | 全新安装 | 回环 TLS | IPK · 升级 | APK · 升级 | 已确认配置保留 | 重启与卸载 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 2.0.1 r2 | aarch64_generic | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.1 r2 | aarch64_cortex-a53 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.1 r2 | aarch64_cortex-a72 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.1 r2 | aarch64_cortex-a76 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.2 r1 | aarch64_generic | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.2 r1 | aarch64_cortex-a53 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.2 r1 | aarch64_cortex-a72 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 2.0.2 r1 | aarch64_cortex-a76 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

**OpenWrt 24.10.8 · `x86_64` · 通过检查项 / 总检查项**

| 协议 | 2.0.1 r2 | 2.0.2 r1 |
| --- | --- | --- |
| Hysteria 2 | 33/33 | 33/33 |
| Shadowsocks | 33/33 | 33/33 |
| Naive TCP | 33/33 | 33/33 |
| Naive QUIC | 33/33 | 33/33 |
| 原生 ShadowTLS 客户端 | 客户端未接受测试证书，未完成端到端验证。 | 无端到端验证结果 |

</details>

<a id="客户端内核与转发模式--200"></a>
<a id="客户端内核与转发模式"></a>

<details>
<summary>2.0.0 r7 · 转发模式与节点切换 · x86_64</summary>

| 客户端 | 版本 | 内核版本 | 转发模式 |
| --- | --- | --- | --- |
| PassWall | 26.12.13-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP REDIRECT + UDP TPROXY · TCP/UDP TPROXY |
| PassWall2 | 26.12.1-r1 | Xray 26.11.9 / sing-box 1.14.10 | TCP/UDP TPROXY |
| OpenClash | 0.48.002 | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| Nikki | 2026.12.12-r1 (LuCI 1.27.0-r1) | Mihomo 1.19.35 | REDIRECT + TPROXY · TUN |
| HomeProxy | `1790927939~fadaa67` | sing-box 1.14.10 | REDIRECT + TPROXY · system TUN |

| 测试项 | 联网状态 | 意外直连 |
| --- | --- | --- |
| 节点 A → B → A | 短暂中断 | 未见意外直连 |
| 开机保护 · 代理不可用 | 阻断 | 未见意外直连 |

| HomeProxy · 连续失败阈值设为 3 次 | 第 2 次 | 第 3 次 | 恢复核验通过 |
| --- | --- | --- | --- |
| 外网 | 放行 | 阻断 | 放行 |

</details>

<details>
<summary>2.0.0 r7 · 已有连接 · 定时断网 · API</summary>

**PassWall · Xray · OpenWrt 24 / iStoreOS 24**

| 送达 / 发送 | TCP | UDP |
| --- | --- | --- |
| 阻断时发送 | 0/16 | 0/16 |
| 恢复后收到的旧消息 | 16/16 | 0/16 |
| 原连接发送新消息 | 336/336 | 336/336 |

阻断期间发送的 TCP 消息在恢复联网后才送达。

**定时断网 · iStoreOS 24 / 25**

| 阶段 | UDP | TCP + UDP | HTTP | Ping |
| --- | --- | --- | --- | --- |
| 阻断前 | 1220/1220 | 752/752 | 112/112 | 360/360 |
| 阻断期间 | 0/1198 | 0/256 | 0/35 | 0/204 |
| 恢复后 | 1440/1440 | 912/912 | 137/137 | 438/438 |

| API 请求 | 请求 A | 请求 B | 外网 |
| --- | --- | --- | --- |
| 相同 ID、时长重试 | 原到期时间 | 不适用 | 阻断 |
| A、B 重叠，撤回 A | 解除 | 生效 | 阻断 |
| 到期 | 解除 | 解除 | 放行 |

</details>

<details>
<summary>2.0.0 r7 · LuCI 与日志</summary>

| 操作 | OpenWrt 24 | OpenWrt 25 |
| --- | --- | --- |
| 保留新配置 | 新配置 | 新配置 |
| 手动恢复 | 原配置 | 原配置 |
| 关页后超时 | 原配置 | 原配置 |
| 同时打开两个 LuCI 标签页，修改端口后切换标签页 | 保留未保存的端口值 | 保留未保存的端口值 |
| 应用中断后手动停服 | 保持停服 | 保持停服 |

| 端口列表 | 结果 |
| --- | --- |
| 1 · 65535 | 接受 |
| 0 · 65536 · 负数、小数 | 拒绝 |

| 测试项 | 结果 |
| --- | --- |
| 测试未保存的设置 | 生效配置不变 |
| 日志轮转 | 当前和上一个日志文件中的记录按顺序衔接。 |
| 损坏的日志 | 跳过 |
| 清空日志 | 检测记录和恢复历史清空 |

</details>

<details>
<summary>1.0.2 · 24 小时运行</summary>

OpenWrt 24.10.8 · PassWall · Xray

| 采样次数 | 四路均无回包的时段 | 部分异常的时段 | 随后恢复的时段 |
| --- | --- | --- | --- |
| 9,531 | 14 | 10 | 24/24 |

</details>

<a id="其他代理内核"></a>
<a id="其他内核与补测"></a>

<details>
<summary>早期版本 · PassWall · ImmortalWrt 24.10.6 / 25.12.2 · 其他内核与协议</summary>

| 代理内核 | 版本 | 验证范围与限制 |
| --- | --- | --- |
| Hysteria2 | 2.13.0 | 故障阻断和恢复通过。 |
| Shadowsocks-Rust | 1.25.0 | 阻断和恢复通过。IPv6 代理需单独验证。 |
| NaiveProxy | 154.0.8037.49，包修订 r5；ImmortalWrt 25 包为 154.0.8037.49.5-r1 | HTTPS 和 QUIC 通过，不支持通用 UDP 转发。 |
| sing-box ShadowTLS v3 客户端 → 原生 ShadowTLS 服务端 | sing-box 1.14.4；shadow-tls 0.2.25 | TCP 代理、阻断和恢复通过。UDP 需单独验证。 |

</details>

## IPv6 设置

代理 IPv6 时，检查 PassWall 的 IPv6 TPROXY 设置。IPv6 UDP 需在 OpenClash 中启用，使用 HomeProxy 时需在当前固件上验证。

[兼容范围与限制](COMPATIBILITY.zh-CN.md) · [检查保护是否生效](GUIDED-SETUP.zh-CN.md#verify) · [运行日志兼容说明](LOG_COMPATIBILITY.zh-CN.md)

[测试脚本](https://github.com/beezcheyenna/Proxy-Guard/tree/main/tests)（共 4,402 份文件）
