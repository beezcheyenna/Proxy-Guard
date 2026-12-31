# 许可范围与第三方材料

[English](LICENSING.md) · [简体中文](LICENSING.zh-CN.md) · [日本語](LICENSING.ja.md) · [Русский](LICENSING.ru.md) · [فارسی](LICENSING.fa.md)

项目原创代码和文档采用 [MIT 许可证](../LICENSE)。第三方组件及上游衍生材料保留各自适用的许可。

## 许可文件

[第三方声明](THIRD_PARTY_NOTICES.zh-CN.md)记录材料、运行依赖与开发工具的使用方式。[组件清单](THIRD_PARTY_COMPONENTS.json)和 [来源记录](../LICENSES/SOURCES.json) 记录来源、版本/修订及许可副本校验值。参见[许可原文](../LICENSES/README.zh-CN.md)。

提供通用许可原文不替代具体作者、NOTICE、逐文件声明或适用的对应源码要求。项目主许可也不改变上游材料的授权。

## 随包提供的 HTTPS 库

IPK 和 APK 中的 `proxy_guard_native.so` 静态链接了 nghttp2 1.72.0（MIT）、libcurl 8.23.0（curl 许可）和 OpenSSL 4.1.1（Apache-2.0）。三份许可原文随包安装到 `/usr/share/proxy-guard/LICENSES/UPSTREAM/`。

## UCI 与系统依赖

插件依赖固件提供的 Lua、ucode、LuCI、UCI、rpcd、firewall4 和 `ca-bundle` 等组件。

在 UCI 修订 `16ff0badbde7e17ec3bd1f827ffe45922956cf86` 中，`libuci.c` 的文件头标明 LGPL v2.1，`lua/uci.c` 标明 GPL v2。包元数据标注为 LGPL-2.1。插件的 Lua 后端直接加载 Lua 绑定，前端 JavaScript 和 ucode 使用各自的 UCI 模块。

如果分发的组合受 GPL 约束，请按实际包含的文件和集成方式遵守适用条款及对应源码要求。

## 日志兼容材料

日志识别包含从固定上游修订提取的消息和译文。当前固定消息表包括 PassWall 家族 55、OpenClash 15、Nikki 11、HomeProxy 4 条；不包含动态匹配模式。

- PassWall/PassWall2：保留对应 GPL v3 来源声明。
- OpenClash：MIT，保留原作者声明。
- Nikki：配方标 GPL3.0+，保留 GPL-3.0-or-later。
- HomeProxy：来源 init 脚本明确标 GPL-2.0-only。

解析和控制逻辑由本项目编写。受版权保护的上游材料保留原有许可。短消息、译文和编排的适用条款需分别判断。

日志监听在独立 ucode 实例中运行，通过 JSON 状态文件与 Lua 后端交互。分发时应结合实际包含的文件、运行依赖和结合方式履行适用许可要求。

## 发布与再分发

分发自有源码时，请保留 MIT 许可、版权及适用的第三方声明。复制或修改上游材料时，请保留原声明和修改记录，并遵守相关许可。若一并分发系统库、固件、代理内核、`node_modules` 或其他二进制文件，请按实际内容核对许可和源码要求。

另见[免责声明](DISCLAIMER.zh-CN.md)。

原文参考：[GNU 许可 FAQ](https://www.gnu.org/licenses/gpl-faq.en.html)、[GNU 许可兼容说明](https://www.gnu.org/licenses/license-compatibility.en.html)、[Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0)。
