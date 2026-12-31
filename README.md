# Proxy Guard

[English](README.md) · [简体中文](docs/README.zh-CN.md) · [日本語](docs/README.ja.md) · [Русский](docs/README.ru.md) · [فارسی](docs/README.fa.md)

**When the proxy fails, block unintended direct connections from protected devices.**

Proxy Guard is a LuCI kill switch for OpenWrt, ImmortalWrt and iStoreOS.

When the proxy is healthy, the client’s routing rules still decide which connections go direct. In protection mode, a confirmed proxy failure blocks Internet traffic in both directions for the selected addresses, **including traffic normally routed directly**. Configured LAN, DNS and management exceptions stay in effect.

Access resumes automatically when recovery checks pass and all other blocks clear.

**Proxy clients:** PassWall · PassWall2 · OpenClash · Nikki · HomeProxy

[Installation](docs/USAGE.md) · [Quick setup](docs/GUIDED-SETUP.md) · [Compatibility](docs/COMPATIBILITY.md) · [Troubleshooting](docs/RECOVERY.md)

<a id="guide-editions"></a>

## Version 2.0.2

Use IPK (`2.0.2-23`) with opkg or APK (`2.0.2-r23`) with apk.

[GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases) · [Changelog](docs/CHANGELOG.md) · [Upgrading](docs/USAGE.md#upgrade)

<a id="guide-setup"></a>

## Installation and first setup

Proxy Guard is off by default. Open **Services → Proxy Guard** in LuCI. Check **Enable Proxy Guard** and start with **Monitor only**. After checking the selected devices and the proxy connection, switch to **Protect Internet access**.

With Proxy Guard enabled, select **Save & Apply**. After the self-check passes, verify access and select **Keep new settings** within 30 seconds to prevent rollback. Turning Proxy Guard off takes effect without confirmation.

[Check that protection works](docs/GUIDED-SETUP.md#verify)

## Features

- **Proxy protection.** Block Internet access at startup, on a schedule or after a confirmed proxy failure.
- **Connection checks.** Official HTTPS is the default. You can use third-party HTTPS and optionally verify the exit IPv4 address.
- **Status and recovery.** See why traffic is blocked, review recent events, and test the proxy settings in the form before applying them.
- **Local control API.** Check status and run diagnostics. In protection mode, you can also start or cancel a timed block. [API guide](docs/API.md)

<a href="docs/images/luci-overview-en.png"><img src="docs/images/luci-overview-en.png" alt="Proxy Guard in LuCI showing Internet access status, general settings and the event log" width="640"></a>

<a id="guide-requirements"></a>
<a id="guide-scope"></a>

## Compatibility and scope

Requires LuCI and firewall4/nftables. Protection covers new and established TCP and UDP connections over IPv4 and IPv6 that cross this router. It cannot cover traffic that bypasses it.

[Protection mode prerequisites](docs/COMPATIBILITY.md#requirements) · [Node switching in PassWall and PassWall2](docs/COMPATIBILITY.md#passwall--passwall2)

<a id="guide-docs"></a>

## Documentation

[User guide](docs/USER-GUIDE.md) · [Build from source](docs/BUILDING.md) · [Privacy](docs/PRIVACY.md) · [PGHB heartbeat and diagnostics](docs/PGHB.md) · [Test matrix](docs/TEST-MATRIX.md)

[MIT License](LICENSE) · [Third-party notices](docs/THIRD_PARTY_NOTICES.md) · [Disclaimer](docs/DISCLAIMER.md) · [Contributing](CONTRIBUTING.md)
