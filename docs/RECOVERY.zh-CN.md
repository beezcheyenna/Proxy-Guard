# 故障排查与恢复

[English](RECOVERY.md) · [简体中文](RECOVERY.zh-CN.md) · [日本語](RECOVERY.ja.md) · [Русский](RECOVERY.ru.md) · [فارسی](RECOVERY.fa.md)

**停止 Proxy Guard 服务后，防火墙规则可能仍在阻断。** 要解除插件的阻断，请按下文明确关闭保护。

[关闭保护，解除阻断](#disable)

## 应用设置后无法访问管理页面？

还没确认保留设置时，先等倒计时结束。超时或在确认前重启，路由器都会恢复之前的设置。如果已经确认，请通过路由器控制台或独立的管理通路，按下文步骤关闭保护。

## 查看恢复状态

先看「上网情况」确认客户端当前是否放行，再看「当前保护原因」和「恢复联网条件」。规则待核验时，在「配置与诊断」选择「检查配置与运行环境」。点「测试当前代理」可以单独检查 SOCKS 通路。

## 找不到菜单或代理客户端

确认这台路由器已安装 `luci-app-proxy-guard`，且安装时没有依赖错误。重新登录 LuCI，查看「服务」菜单。如果客户端识别失败，确认它已安装并运行。安装了多个客户端时，请手动选择。

## 为什么无法确认保留配置？

点击「**检查配置与运行环境**」。对照[启用保护前](COMPATIBILITY.zh-CN.md#requirements)检查入口设备、流量卸载和桥接提示。规则待核验时倒计时仍在继续。超时后先等路由器回退，再处理提示的问题并重新应用。

<a id="still-online"></a>

## 代理已经停了，设备为什么还能上网？

1. 先看总开关和工作模式。「仅监测」只记录故障。使用保护模式时，查看总览和事件日志，确认故障是否已达到阻断条件。单次检测失败可能还没达到阈值。
2. 若总览已显示阻断，分别核对 IPv4、IPv6 的实际入口、网关与源地址是否匹配保护范围，并检查流量是否命中放行例外。

[流量经过这台路由器吗？](COMPATIBILITY.zh-CN.md#routes) · [按代理客户端检查设置](COMPATIBILITY.zh-CN.md#clients)

## 代理测试通过，设备仍无法上网

先看总览列出的阻断原因。手动测试成功不会清除后台检测发现的故障。

如果是定时阻断，先核对结束时间和 UTC 偏移。如果是 API 限时断网，等待到期或由授权程序撤回。所有生效的阻断原因解除后才会恢复。

重启后，客户端的服务可能还在启动。请查看「恢复联网条件」，等待配置的延时结束并满足连续成功次数。若仍显示规则待核验，先检查对应提示。

[运行日志兼容说明](LOG_COMPATIBILITY.zh-CN.md)

<a id="代理检测失败"></a>

## 代理能用，检测却失败

核对代理客户端在路由器上监听的 SOCKS5 端口。查看事件日志，区分 HTTPS 超时、出口 IPv4 不符和可选的 UDP 检测失败。

[端口设置](USER-GUIDE.zh-CN.md#ports) · [测试当前代理](USER-GUIDE.zh-CN.md#test-current-proxy)

## 只有 IPv4 被阻断，或其他设备也断网

检查向导预填的网段是否仍在保护列表中，以及 IPv6 前缀是否变化。选中 IPv4 地址不会自动纳入同一设备的 IPv6 地址。

[先设置一台设备](GUIDED-SETUP.zh-CN.md#example)

<a id="disable"></a>

## 关闭保护，解除阻断

如需解除本插件的阻断，在「基本设置」取消勾选「启用保护功能」，再点「保存并应用」。回到总览确认保护已关闭。

如能通过控制台管理路由器，可用下面的命令明确关闭保护。每次运行都会先在 `/root/` 生成独立的配置备份。确认执行状态为关闭，再从受保护客户端验证访问。

```sh
umask 077
backup=$(mktemp /root/proxy_guard.before-recovery.XXXXXX) &&
cp /etc/config/proxy_guard "$backup" &&
uci set proxy_guard.main.enabled='0' &&
uci commit proxy_guard &&
printf '%s\n' '{}' | ucode /usr/lib/proxy-guard/setup-lock.uc apply &&
/etc/init.d/proxy-guard restart &&
ubus call proxy_guard status
```

[安装指南](USAGE.zh-CN.md) · [检查保护是否生效](GUIDED-SETUP.zh-CN.md#verify) · [隐私说明](PRIVACY.zh-CN.md)
