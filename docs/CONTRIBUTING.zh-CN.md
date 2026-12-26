# 参与贡献

[English](../CONTRIBUTING.md) · [简体中文](CONTRIBUTING.zh-CN.md) · [日本語](CONTRIBUTING.ja.md) · [Русский](CONTRIBUTING.ru.md) · [فارسی](CONTRIBUTING.fa.md)

欢迎提交可复现的问题、兼容性结果、文档修正和目标明确的拉取请求。

提交拉取请求（PR）前，请先[搜索本仓库的议题](https://github.com/beezcheyenna/Proxy-Guard/issues?q=is%3Aissue)。已有相关议题就直接引用，无需重复创建。如果没有，请先创建议题。四种议题表单和 PR 模板均使用英文，填写时可使用你熟悉的语言。

提交议题或 PR 前，所有人（包括仓库所有者）都须亲自审阅内容并勾选底部的确认框。议题表单中的确认项为 **Human review**。如果使用 AI 辅助撰写议题、PR 说明或代码，须由需求提出者本人先确认实际需求、审阅最终版本并明确同意提交。AI 不能代为批准。

## 报告问题

- [报告问题](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=bug_report.yml)
- [建议功能](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=feature_request.yml)

请说明你做了什么、预期会发生什么，以及实际结果。只需描述相关设备之间的连接方式，用 `192.0.2.0/24` 等示例网段代替真实地址。

普通问题可在脱敏后公开反馈。请勿公开未修复的漏洞细节。 [隐私说明](PRIVACY.zh-CN.md)

## 反馈兼容性

- [反馈兼容性](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=compatibility.yml)

请附上固件、架构、Proxy Guard 版本、运行中的代理客户端和内核版本、转发模式。简述网络拓扑、实机或虚拟机环境，以及哪些流量被阻断或放行。

<a id="修改行为前"></a>

## 提交代码

涉及服务、路由或防火墙变更的测试，请在可重建的隔离虚拟机内进行。保留访问控制与证书校验，避免改动无关的网络设置。

[构建](BUILDING.zh-CN.md) · [测试矩阵](TEST-MATRIX.zh-CN.md)

<a id="拉取请求与证据"></a>

## 提交拉取请求

在 PR 描述的第一个非空行填写 `Related issue: #123`，把 `123` 换成本仓库中早于该 PR 创建的议题编号。不能用 PR 编号代替，也不能只写 `Fixes #123`。向开发分支提交时也使用这一格式。只有仓库所有者本人创建的 PR 可以省略议题。

所有提交者（包括仓库所有者）都须保留以下三个英文标题，并完成各项内容。

- `## Summary` — 说明改了什么、为什么改。
- `## Testing` — 说明测试方法、结果和仍存在的限制。如果没有测试，请说明原因。
- `## Confirmation` — 完成审阅和确认后，把最后一项的 `[ ]` 改为 `[x]`。

请勿附上安装包或私有日志。保留原有许可和声明。 [许可说明](LICENSING.zh-CN.md)

## 文档与翻译

- [反馈文档](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=documentation.yml)

英文是文档主稿。英文文件不带语言后缀，简体中文、日语、俄语和波斯语译文分别使用 `.zh-CN.md`、`.ja.md`、`.ru.md` 和 `.fa.md`。功能改变时，更新英文主稿和相关译文。正文链接指向同语种页面，使用语言导航切换语言。近期更新日志提供五种语言，更早的条目见英文更新日志。保留原始许可证和第三方声明。

提交拉取请求前，请通读相关译文，并在仓库根目录运行文档检查脚本，核对本地链接、语言导航、包名和版本。

```sh
python3 tools/check_docs.py
```
