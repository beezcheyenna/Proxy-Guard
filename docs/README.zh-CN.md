# Proxy Guard

[English](../README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Русский](README.ru.md) · [فارسی](README.fa.md)

**代理故障时，阻止受保护设备意外直连。**

**支持的代理客户端：** PassWall · PassWall2 · OpenClash · Nikki · HomeProxy。支持情况取决于客户端版本和转发模式。[兼容说明](COMPATIBILITY.zh-CN.md)

Proxy Guard 是 OpenWrt 和 iStoreOS 的 LuCI 插件。启用保护后，确认代理故障时会自动阻断所选设备的外网流量，恢复检查通过后再放行。保护覆盖实际经过路由器的 IPv4、IPv6、TCP、UDP 流量，包括已建立的连接。

<a id="guide-editions"></a>

## 1.0.2 版本

此版本的安装包分为 IPK（`1.0.2-1`）和 APK（`1.0.2-r1`），分别用于 opkg 和 apk 固件。 [GitHub 发行页](https://github.com/beezcheyenna/Proxy-Guard/releases) · [安装指南](USAGE.zh-CN.md) · [更新日志](CHANGELOG.zh-CN.md)

使用受支持的 nftables 配置时，启用保护总开关、选择保护模式并开启代理客户端服务监视后，Proxy Guard 会在 PassWall 或 PassWall2 切换节点时阻断本应走代理的流量。核对新转发规则并确认代理连通后恢复放行。

<a id="guide-setup"></a>

## 安装与首次设置

1. 先按安装指南选择与你的固件匹配的安装包。使用 APK 时，先导入同一发行提供的公钥。
2. 在 LuCI 打开 **服务 → 代理连接保护**，通过引导核对代理客户端、SOCKS 端口、入口设备、地址范围和局域网例外。先选 **仅监测**，点击 **保存并应用** 并确认，再用一台设备核对实际流量路径。
3. 准备好后切换到保护模式，点击 **保存并应用**。自检通过后在 30 秒内确认。规则待核验时，保留按钮暂不可用，原倒计时继续。未确认会自动回退。

首次安装时，保护总开关、定时保护、出口 IPv4 校验和内网控制 API 默认关闭。**保存**只暂存编辑，**保存并应用**才会生效。

## 主要功能

- **代理保护。** 可在开机时、设定时段或确认代理故障时阻断外网。定时结束时，如果已有有效的检测结果且其他阻断原因都已解除，设备可恢复联网。
- **连接检测。** 默认使用官方 HTTPS，可切换到第三方 HTTPS，并按需校验出口 IPv4。
- **状态与恢复。** 查看当前阻断原因和事件日志，也可测试当前代理设置。新装时默认关闭资源占用统计。
- **内网控制 API。** 可查询状态、发起限时断网，并在 LuCI 替换 UUID。[API 使用说明](USAGE.zh-CN.md#local-api)

<a href="images/luci-overview.png"><img src="images/luci-overview.png" alt="LuCI 总览整页，包含上网状态、基本设置、日志和底部的保存并应用" width="640"></a>

<a id="guide-requirements"></a>
<a id="guide-scope"></a>

## 兼容与保护范围

路由器需要 LuCI 和 firewall4/nftables。插件仅保护实际经过路由器的流量。同网段无 NAT 的旁路由可能收不到回程流量。局域网、DNS 和管理访问按配置保留。转发模式和流量卸载限制见[兼容说明](COMPATIBILITY.zh-CN.md)。

<a id="guide-docs"></a>

## 使用说明

[用户指南](USER-GUIDE.zh-CN.md) · [安装与卸载](USAGE.zh-CN.md) · [故障排查与恢复](RECOVERY.zh-CN.md) · [源码构建](BUILDING.zh-CN.md) · [隐私说明](PRIVACY.zh-CN.md) · [PGHB 心跳与诊断说明](PGHB.zh-CN.md)

[MIT 许可证](../LICENSE) · [第三方声明](THIRD_PARTY_NOTICES.zh-CN.md) · [免责声明](DISCLAIMER.zh-CN.md) · [参与贡献](CONTRIBUTING.zh-CN.md)
