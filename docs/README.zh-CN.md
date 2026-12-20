# Proxy Guard

[English](../README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Русский](README.ru.md) · [فارسی](README.fa.md)

**代理故障时，阻止受保护设备意外直连。**

Proxy Guard 是一款适用于 OpenWrt 和 iStoreOS 的代理断网保护插件（Kill Switch），通过 LuCI 管理。

代理正常时，流量按代理客户端原有规则分流。在保护模式下，确认代理故障后，Proxy Guard 会双向阻断所选地址的外网流量，**包括原本按规则直连的流量**。局域网、DNS 和管理访问按配置保留。

恢复检测通过且其他阻断原因解除后，自动放行。

**支持的代理客户端：** PassWall · PassWall2 · OpenClash · Nikki · HomeProxy

[安装指南](USAGE.zh-CN.md) · [快速配置](GUIDED-SETUP.zh-CN.md) · [兼容性](COMPATIBILITY.zh-CN.md) · [故障排查](RECOVERY.zh-CN.md)

<a id="guide-editions"></a>

## 2.0.0 版本

此版本的安装包分为 IPK（`2.0.0-8`）和 APK（`2.0.0-r8`），分别用于 opkg 和 apk 固件。 [GitHub 发行页](https://github.com/beezcheyenna/Proxy-Guard/releases) · [更新日志](CHANGELOG.zh-CN.md)

<a id="guide-setup"></a>

## 安装与首次设置

首次安装默认关闭保护。在 LuCI 打开「服务 → 代理连接保护」，先用「仅监测」核对范围，再切换到「保护」。自检通过后须在 30 秒内确认，否则配置自动回退。

[检查保护是否生效](GUIDED-SETUP.zh-CN.md#verify)

## 主要功能

- **代理保护。** 可在开机时、指定时段或确认代理故障后阻断外网。
- **连接检测。** 默认使用官方 HTTPS，可切换到第三方 HTTPS，并按需校验出口 IPv4。
- **状态与恢复。** 查看当前阻断原因和事件日志，也可测试当前代理设置。
- **内网控制 API。** 查询状态、运行诊断，以及发起或撤回限时断网。 [API 使用说明](API.zh-CN.md)

<a href="images/luci-overview.png"><img src="images/luci-overview.png" alt="LuCI 总览整页，包含上网状态、基本设置、日志和底部的保存并应用" width="640"></a>

<a id="guide-requirements"></a>
<a id="guide-scope"></a>

## 兼容与保护范围

需要 LuCI 和 firewall4/nftables。保护范围涵盖经过本机的 IPv4 和 IPv6 流量，包括新建和已有的 TCP、UDP 连接。插件无法拦截绕过本机的流量。

[保护模式的环境条件](COMPATIBILITY.zh-CN.md#requirements) · [PassWall 与 PassWall2 的节点切换保护](COMPATIBILITY.zh-CN.md#passwall--passwall2)

<a id="guide-docs"></a>

## 使用说明

[用户指南](USER-GUIDE.zh-CN.md) · [源码构建](BUILDING.zh-CN.md) · [隐私说明](PRIVACY.zh-CN.md) · [PGHB 心跳与诊断说明](PGHB.zh-CN.md) · [测试矩阵](TEST-MATRIX.zh-CN.md)

[MIT 许可证](../LICENSE) · [第三方声明](THIRD_PARTY_NOTICES.zh-CN.md) · [免责声明](DISCLAIMER.zh-CN.md) · [参与贡献](CONTRIBUTING.zh-CN.md)
