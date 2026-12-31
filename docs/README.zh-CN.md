# Proxy Guard

[English](../README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Русский](README.ru.md) · [فارسی](README.fa.md)

**代理故障时，阻止受保护设备意外直连。**

Proxy Guard 是适用于 OpenWrt、ImmortalWrt 和 iStoreOS 的 LuCI 代理断网保护插件（Kill Switch）。

代理正常时，流量按代理客户端原有规则分流。在保护模式下，确认代理故障后，Proxy Guard 会双向阻断所选地址的外网流量，**包括原本按规则直连的流量**。局域网、DNS 和管理访问按配置保留。

恢复检测通过且其他阻断原因解除后，自动放行。

**支持的代理客户端：** PassWall · PassWall2 · OpenClash · Nikki · HomeProxy

[安装指南](USAGE.zh-CN.md) · [快速配置](GUIDED-SETUP.zh-CN.md) · [兼容性](COMPATIBILITY.zh-CN.md) · [故障排查](RECOVERY.zh-CN.md)

<a id="guide-editions"></a>

## 2.0.2 版本

opkg 固件使用 IPK（`2.0.2-23`），apk 固件使用 APK（`2.0.2-r23`）。

[GitHub 发行页](https://github.com/beezcheyenna/Proxy-Guard/releases) · [更新日志](CHANGELOG.zh-CN.md) · [升级说明](USAGE.zh-CN.md#upgrade)

<a id="guide-setup"></a>

## 安装与首次设置

Proxy Guard 默认关闭。在 LuCI 打开「代理连接保护」，勾选「启用 Proxy Guard」。先用「仅监测」核对设备范围和代理连接，再切换到「保护模式」。

启用状态下点击「保存并应用」，自检通过后有 30 秒时间核对联网情况并点击「保留新配置」。超时会自动回退。关闭 Proxy Guard 并应用时无需确认。

[检查保护是否生效](GUIDED-SETUP.zh-CN.md#verify)

## 主要功能

- **代理保护。** 可在开机时、指定时段或确认代理故障后阻断外网。
- **连接检测。** 默认使用官方 HTTPS，可切换到第三方 HTTPS，并按需校验出口 IPv4。
- **状态与恢复。** 查看阻断原因和事件日志。应用新配置前，可以先测试表单中的代理设置。
- **内网控制 API。** 可查询状态、运行诊断。保护模式下还可发起或撤回限时断网。 [API 使用说明](API.zh-CN.md)

<a href="images/luci-overview.png"><img src="images/luci-overview.png" alt="LuCI 中的 Proxy Guard 概览，显示外网访问状态、基本设置和事件日志" width="640"></a>

<a id="guide-requirements"></a>
<a id="guide-scope"></a>

## 兼容与保护范围

需要 LuCI 和 firewall4/nftables。保护范围涵盖经过本机的 IPv4 和 IPv6 流量，包括新建和已有的 TCP、UDP 连接。插件无法拦截绕过本机的流量。

[保护模式的环境条件](COMPATIBILITY.zh-CN.md#requirements) · [PassWall 与 PassWall2 的节点切换保护](COMPATIBILITY.zh-CN.md#passwall--passwall2)

<a id="guide-docs"></a>

## 使用说明

[用户指南](USER-GUIDE.zh-CN.md) · [源码构建](BUILDING.zh-CN.md) · [隐私说明](PRIVACY.zh-CN.md) · [PGHB 心跳与诊断说明](PGHB.zh-CN.md) · [测试矩阵](TEST-MATRIX.zh-CN.md)

[MIT 许可证](../LICENSE) · [第三方声明](THIRD_PARTY_NOTICES.zh-CN.md) · [免责声明](DISCLAIMER.zh-CN.md) · [参与贡献](CONTRIBUTING.zh-CN.md)
