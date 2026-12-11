# 参与贡献

[English](../CONTRIBUTING.md) · [简体中文](CONTRIBUTING.zh-CN.md) · [日本語](CONTRIBUTING.ja.md) · [Русский](CONTRIBUTING.ru.md) · [فارسی](CONTRIBUTING.fa.md)

欢迎提交可复现的问题、兼容性结果、文档修正和目标明确的拉取请求。

- [报告问题](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=bug_report.yml)
- [反馈兼容性](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=compatibility.yml)
- [建议功能](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=feature_request.yml)
- [反馈文档](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=documentation.yml)

普通问题可在脱敏后公开反馈。请勿公开未修复的漏洞细节。

## 修改行为前

1. 说明触发条件、预期和实际结果。用文档地址和最小脱敏拓扑。
2. 记录固件、内核、架构、包格式、已安装的 Proxy Guard 版本、实际代理内核及转发模式。区分包元数据与正在运行的程序。
3. 使用获授权的隔离环境。管理服务、路由和防火墙的脚本在一次性 VM 内执行。
4. 保持修改聚焦。保留 ACL、证书校验和无关的 NAT/DNS/网络配置。

参见[构建](BUILDING.zh-CN.md)和[测试矩阵](TEST-MATRIX.zh-CN.md)。实机安装与数据路径另行验证。

## 文档与翻译

英文是文档主稿。英文文件不带语言后缀，简体中文、日语、俄语和波斯语译文分别使用 `.zh-CN.md`、`.ja.md`、`.ru.md` 和 `.fa.md`。功能改变时，更新英文主稿和相关译文。正文链接指向同语种页面，使用语言导航切换语言。近期更新日志提供五种语言，更早的条目见英文更新日志。保留原始许可证和第三方声明。

在仓库根目录运行以下检查。

```sh
python3 tools/check_docs.py
python3 -m unittest discover -s tools/tests -p 'test_check_docs.py'
```

检查文档完整性、链接语言、锚点、版本和包名。准确性仍需要阅读译文。提交 PR 前运行上面的离线检查。发布与默认分支版本对应的正式版后，在默认分支运行 `python3 tools/check_docs.py --latest-release beezcheyenna/Proxy-Guard`，核对发行标签、附件和文档链接。

## 拉取请求与证据

说明问题、改动、验证及剩余限制。兼容结果提供确切版本和日期，区分模拟、隔离 VM 和实际部署，并保留初次失败。提交文档时去掉生成包、私有日志和无关格式修改。保留仓库许可与第三方声明，详见[许可说明](LICENSING.zh-CN.md)。
