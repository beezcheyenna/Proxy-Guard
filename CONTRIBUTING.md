# Contributing

[English](CONTRIBUTING.md) · [简体中文](docs/CONTRIBUTING.zh-CN.md) · [日本語](docs/CONTRIBUTING.ja.md) · [Русский](docs/CONTRIBUTING.ru.md) · [فارسی](docs/CONTRIBUTING.fa.md)

Proxy Guard welcomes reproducible bug reports, compatibility results, documentation fixes and focused pull requests.

## Report a problem

- [Bug report](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=bug_report.yml)
- [Feature request](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=feature_request.yml)

Describe what you did, what you expected and what happened. Show only the network paths involved, using example addresses such as `192.0.2.0/24` in place of real ones.

Use public issues for ordinary problems and share redacted evidence. Keep unpatched vulnerability details out of public issues. [Privacy](docs/PRIVACY.md)

## Share compatibility results

- [Compatibility report](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=compatibility.yml)

Include the firmware, architecture, Proxy Guard version, running client and core versions, and forwarding mode. Describe the topology, whether the router was physical or virtual, and which traffic was blocked or allowed.

<a id="before-changing-behavior"></a>

## Contribute code

Use a disposable VM for tests that modify services, routes or firewall rules. Keep unrelated network settings intact and preserve access controls and certificate validation.

[building](docs/BUILDING.md) · [test matrix](docs/TEST-MATRIX.md)

<a id="pull-requests-and-evidence"></a>

## Open a pull request

Describe the change, how you tested it and any remaining limits. Exclude packages and private logs. Keep existing licenses and notices. [Licensing](docs/LICENSING.md)

## Documentation and translations

- [Documentation feedback](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=documentation.yml)

English is the source language for the documentation. Use the unsuffixed Markdown file for the English text and `.zh-CN.md`, `.ja.md`, `.ru.md`, or `.fa.md` for translations. When behavior changes, update the English page and its translations. Keep links in the reader’s language and use the language menu to switch languages. Recent changelog entries are available in all five languages. Earlier entries are in English. Preserve the original license texts and distribution notices.

Before opening a pull request, review the translated pages in context. Run the documentation checker from the repository root to verify local links, language menus, package names and versions.

```sh
python3 tools/check_docs.py
```
