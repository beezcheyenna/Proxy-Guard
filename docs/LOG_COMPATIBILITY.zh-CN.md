# 运行日志兼容说明

[English](LOG_COMPATIBILITY.md) · [简体中文](LOG_COMPATIBILITY.zh-CN.md) · [日本語](LOG_COMPATIBILITY.ja.md) · [Русский](LOG_COMPATIBILITY.ru.md) · [فارسی](LOG_COMPATIBILITY.fa.md)

日志监视依赖客户端服务监视，识别的是客户端自身的日志，不受 LuCI 界面语言影响。只有在保护模式下，日志事件才可能触发阻断。

## 触发与恢复

重启、停止、启动失败或转发规则变更都可能触发阻断。仅凭日常下载、更新或辅助节点报错，无法判定主代理已停止。

重启后，插件会检查本次启动的完成消息，并等待所需服务就绪、代理重新通过检测。仅收到规则加载消息不会恢复联网。

**检测到日志缺口时**，即使缺少启动完成消息，插件也可在核验所需服务、SOCKS 监听和转发规则后重新检测代理。日志缺口本身不会解除阻断。如果仍未恢复联网，请查看概览中的「当前运行状态」和「恢复联网还需满足的条件」。

[故障排查与恢复](RECOVERY.zh-CN.md) · [测试矩阵](TEST-MATRIX.zh-CN.md)

## 支持的日志格式

| 客户端 | 日志格式 | 可识别的消息 |
| --- | --- | --- |
| PassWall | `YYYY-MM-DD HH:MM:SS: message` | 中文的重启、规则变更和启动完成消息，兼容旧版措辞。 |
| PassWall2 | `YYYY-MM-DD HH:MM:SS: message` | 英语、简体中文、繁体中文、俄语和波斯语的重启、规则变更及启动完成消息。 |
| OpenClash | `YYYY-MM-DD HH:MM:SS [level] message` | 英语的启动、停止、重启、启动失败和防火墙规则重载消息。 |
| Nikki | `[YYYY-MM-DD HH:MM:SS] [component] message` | App、Core、Proxy、Profile 的英语消息，包括启动、延迟启动、停止、配置错误和 TUN 接口等待超时。 |
| HomeProxy | `YYYY-MM-DD HH:MM:SS [DAEMON] message` | 英语的服务重载、停止和配置错误消息，以及带版本号的 sing-box 启动完成消息。 |

如果没识别到重启，请检查日志路径、时间戳和消息格式。衍生版本或译文可能改变日志内容，两次轮询之间的短暂中断也可能被漏掉。

<details>
<summary>时间戳与读取限制</summary>

日志时间戳使用路由器本地时区，不受定时断网的 UTC 偏移影响。每轮最多读取 64 KiB，支持 CRLF、分次写入的行、日志截断和轮转。

</details>

<details>
<summary>上游版本与开发参考</summary>

- [PassWall — 5e2bbfa8](https://github.com/Openwrt-Passwall/openwrt-passwall/tree/5e2bbfa8e6a32f7e54a7fe29891a28fb05439e52)
- [PassWall2 — 896c586a](https://github.com/Openwrt-Passwall/openwrt-passwall2/tree/896c586a27c9a7c0b9e3d75b631965dea86b9945)
- [OpenClash — e553e82e](https://github.com/vernesong/OpenClash/tree/e553e82e01c697aefbe1555261a503f425e00ccd)
- [Nikki — 78e1a751](https://github.com/nikkinikki-org/OpenWrt-nikki/tree/78e1a751d55ed0762811f054ee699049473da7b8)
- [HomeProxy — fadaa676](https://github.com/immortalwrt/homeproxy/tree/fadaa676104f59ff6ace480a780a258d846d0aec)

PassWall / PassWall2 `26.11.3-1` · [PassWall 0b969d5a](https://github.com/Openwrt-Passwall/openwrt-passwall/tree/0b969d5a49743a9725c8dc283b01753c5217dd0d) · [PassWall2 176e27cb](https://github.com/Openwrt-Passwall/openwrt-passwall2/tree/176e27cb8d9852ce9b30d2e180810b544d8fc9dc)

HomeProxy 的日志签名取自上游修订 `fadaa676`。实测客户端版本见[测试矩阵](TEST-MATRIX.zh-CN.md)。

上游日志消息沿用原许可，详见[第三方声明](THIRD_PARTY_NOTICES.zh-CN.md)。

</details>
