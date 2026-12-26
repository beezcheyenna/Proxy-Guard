# 安装与使用

[English](USAGE.md) · [简体中文](USAGE.zh-CN.md) · [日本語](USAGE.ja.md) · [Русский](USAGE.ru.md) · [فارسی](USAGE.fa.md)

[快速配置](GUIDED-SETUP.zh-CN.md) · [故障排查](RECOVERY.zh-CN.md) · [源码构建](BUILDING.zh-CN.md)

<a id="choose-package"></a>

## 我该下载哪个安装包？

opkg 使用 IPK，apk 使用 APK。架构名须与固件完整匹配，依赖从对应固件的软件源安装。

**可选架构**

`x86_64` · `aarch64_generic` · `aarch64_cortex-a53` · `aarch64_cortex-a72` · `aarch64_cortex-a76`

## 下载与校验

[GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases)

从同一发行页下载安装包和 `SHA256SUMS`。使用 APK 时还需下载 `proxy-guard-local.pem`。

以下以 2.0.1 的 `x86_64` 安装包为例。请将 `PG_PACKAGE` 和安装命令中的文件名换成实际下载的文件名。

```sh
PG_PACKAGE=luci-app-proxy-guard_2.0.1-2_x86_64.ipk
# PG_PACKAGE=luci-app-proxy-guard-2.0.1-r2_x86_64.apk
awk -v f="$PG_PACKAGE" '$2 == f { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS > SHA256SUMS.selected &&
sha256sum -c SHA256SUMS.selected
```

确认所选文件的校验结果为 `OK`。也可以运行 `shasum -a 256 "$PG_PACKAGE"`，将完整摘要与 `SHA256SUMS` 中该文件的摘要逐位比对。

SHA-256 只能核对文件与清单是否一致，发布者身份需另行确认。

使用 APK 时，先用同一份校验清单核对 `proxy-guard-local.pem`，再导入公钥供 apk 验签。

```sh
awk '$2 == "proxy-guard-local.pem" { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS > SHA256SUMS.key &&
sha256sum -c SHA256SUMS.key
```

<a id="installation"></a>

<a id="安装与卸载"></a>

## 安装软件包

将已校验的文件放入路由器的 `/tmp`，以 root 身份执行对应格式的安装命令。

### IPK (opkg)

```sh
opkg install /tmp/luci-app-proxy-guard_2.0.1-2_x86_64.ipk
```

### APK (apk)

先导入公钥。离线安装时，请先备齐依赖，再使用 `apk --no-network add`。

```sh
mkdir -p /etc/apk/keys &&
cp /tmp/proxy-guard-local.pem /etc/apk/keys/proxy-guard-local.pem &&
chmod 0644 /etc/apk/keys/proxy-guard-local.pem &&
apk add /tmp/luci-app-proxy-guard-2.0.1-r2_x86_64.apk
```

<a id="guide-setup"></a>

## 首次设置

在 LuCI 的「服务」或「服务规则」菜单中打开「代理连接保护」，启动设置引导。

在向导中勾选「启用 Proxy Guard」，选择「仅监测」，再点击「保存并应用」。核验通过后，请先检查设备能否正常上网。确认符合预期后，在 30 秒内点击「保留新配置」。如果设备意外断网，请点击「立即恢复原配置」或等待倒计时结束，路由器会自动回退。

启用阻断前，点击「测试表单中的代理设置」检查页面上填写的参数。测试窗口中的「运行官方 HTTPS 详细诊断」使用路由器上已生效的设置。两项测试都不会解除阻断。

[快速配置](GUIDED-SETUP.zh-CN.md) · [检查保护是否生效](GUIDED-SETUP.zh-CN.md#verify) · [保护模式的环境条件](COMPATIBILITY.zh-CN.md#requirements)

**停止 Proxy Guard 服务后，防火墙规则可能仍在阻断。** 如需解除本插件的阻断，请在「基本设置」中取消勾选「启用 Proxy Guard」，再点击「保存并应用」。如果无法访问 LuCI，请按[恢复步骤](RECOVERY.zh-CN.md)操作。

<a id="upgrade"></a>

## 升级

升级前，请先完成待确认的操作或等待回退结束，再备份路由器配置。「原始 UCI 配置」中的「下载当前编辑内容」会导出未保存的修改和你输入的敏感信息。已隐藏的值仍为占位符，单靠此文件可能无法完整恢复配置。

安装与固件匹配的新包后，回到 LuCI 核对已保存的设置和保护范围。

如果使用 [PGHB](PGHB.zh-CN.md) 检测连通性或校验出口 IPv4，升级后请先在「仅监测」模式下[测试代理](USER-GUIDE.zh-CN.md#test-current-proxy)，确认官方心跳通过后再切换到「保护模式」。2.0.1 r2 的官方检测要求 TLS 1.3 和 `X25519MLKEM768`，连续检测失败可能触发断网。

## 卸载

只执行与你的包管理器对应的那一行。

```sh
opkg remove luci-app-proxy-guard
apk --no-network del luci-app-proxy-guard
```

<a id="test-current-proxy"></a>
<a id="guarded-suspend"></a>
<a id="local-api"></a>
<a id="api-status"></a>
<a id="查询保护状态"></a>
<a id="api-diagnostics"></a>
<a id="执行诊断"></a>
<a id="api-block"></a>
<a id="发起限时断网"></a>
<a id="api-cancel"></a>
<a id="撤回限时断网"></a>
<a id="常见错误"></a>
<a id="test-startup-protection"></a>

[测试表单中的代理设置](USER-GUIDE.zh-CN.md#test-current-proxy) · [如何检查开机保护是否生效](GUIDED-SETUP.zh-CN.md#test-startup-protection) · [休眠与唤醒](USER-GUIDE.zh-CN.md#guarded-suspend) · [内网 API](API.zh-CN.md)

[使用指南](USER-GUIDE.zh-CN.md) · [故障排查与恢复](RECOVERY.zh-CN.md)
