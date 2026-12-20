# Proxy Guard

[English](README.md) · [简体中文](docs/README.zh-CN.md) · [日本語](docs/README.ja.md) · [Русский](docs/README.ru.md) · [فارسی](docs/README.fa.md)

**When the proxy fails, block unintended direct connections from protected devices.**

Proxy Guard is a LuCI kill switch for OpenWrt and iStoreOS.

When the proxy is healthy, the client’s routing rules still decide which connections go direct. In Protect mode, a confirmed proxy failure blocks Internet traffic in both directions for the selected addresses, **including traffic normally routed directly**. Configured LAN, DNS and management exceptions stay in effect.

Access resumes automatically when recovery checks pass and all other blocks clear.

**Proxy clients:** PassWall · PassWall2 · OpenClash · Nikki · HomeProxy

[Installation](docs/USAGE.md) · [Quick setup](docs/GUIDED-SETUP.md) · [Compatibility](docs/COMPATIBILITY.md) · [Troubleshooting](docs/RECOVERY.md)

<a id="guide-editions"></a>

## Version 2.0.0

The package revisions for this version are IPK (`2.0.0-8`) for opkg and APK (`2.0.0-r8`) for apk. [GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases) · [Changelog](docs/CHANGELOG.md)

<a id="guide-setup"></a>

## Installation and first setup

Protection is off by default. In LuCI, open **Services → Proxy Guard**. Start with **Monitor only**, check the scope, then switch to **Protect**. Confirm within 30 seconds of a successful self-check or the router will roll back the change.

[Check that protection works](docs/GUIDED-SETUP.md#verify)

## Features

- **Proxy protection.** Block Internet access at startup, on a schedule or after a confirmed proxy failure.
- **Connection checks.** Official HTTPS is the default. You can use third-party HTTPS and optionally verify the exit IPv4 address.
- **Status and recovery.** See why traffic is blocked, view recent events, and test the current proxy settings.
- **Local control API.** Query status, run diagnostics, and start or cancel a timed block. [API guide](docs/API.md)

<a href="docs/images/luci-overview-en.png"><img src="docs/images/luci-overview-en.png" alt="Full Proxy Guard overview in LuCI with Internet status, settings, logs and the save controls" width="640"></a>

<a id="guide-requirements"></a>
<a id="guide-scope"></a>

## Compatibility and scope

Requires LuCI and firewall4/nftables. Protection covers new and established TCP and UDP connections over IPv4 and IPv6 that cross this router. It cannot cover traffic that bypasses it.

[Protection mode prerequisites](docs/COMPATIBILITY.md#requirements) · [Node switching in PassWall and PassWall2](docs/COMPATIBILITY.md#passwall--passwall2)

<a id="guide-docs"></a>

## Documentation

[User guide](docs/USER-GUIDE.md) · [Build from source](docs/BUILDING.md) · [Privacy](docs/PRIVACY.md) · [PGHB heartbeat and diagnostics](docs/PGHB.md) · [Test matrix](docs/TEST-MATRIX.md)

[MIT License](LICENSE) · [Third-party notices](docs/THIRD_PARTY_NOTICES.md) · [Disclaimer](docs/DISCLAIMER.md) · [Contributing](CONTRIBUTING.md)
