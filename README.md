# Proxy Guard

[English](README.md) · [简体中文](docs/README.zh-CN.md) · [日本語](docs/README.ja.md) · [Русский](docs/README.ru.md) · [فارسی](docs/README.fa.md)

**When the proxy fails, block unintended direct connections from protected devices.**

**Proxy clients:** PassWall · PassWall2 · OpenClash · Nikki · HomeProxy. Support depends on the client version and forwarding mode. [Compatibility guide](docs/COMPATIBILITY.en.md)

Proxy Guard is a LuCI application for OpenWrt and iStoreOS. With protection enabled, it blocks Internet traffic for selected devices after a confirmed proxy failure and restores access after recovery checks pass. Protection covers IPv4 and IPv6, TCP and UDP, including established connections that pass through the router.

<a id="guide-editions"></a>

## Version 1.0.1

Download the package for your firmware. Use IPK (`1.0.1-1`) with opkg or APK (`1.0.1-r1`) with apk. [GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases/tag/v1.0.1) · [Installation guide](docs/USAGE.en.md) · [Changelog](docs/CHANGELOG.md)

Official HTTPS checks now renew access earlier. **Waiting for a new access permit** on the overview means the proxy check passed and the firewall has yet to grant access.

<a id="guide-setup"></a>

## Installation and first setup

1. Follow the installation guide to choose the package for your firmware. For APK, import the public key provided with the same release first.
2. In LuCI, open **Services → Proxy Guard**. Run the wizard and review the proxy client, SOCKS port, ingress interfaces, address scopes and local exceptions. Start in **Monitor only**, click **Save & Apply**, confirm the settings and verify one device’s traffic path.
3. When ready, select protection mode and click **Save & Apply**. After the self-check, keep the settings within 30 seconds. If the rules need verification, the keep button is disabled while the same countdown continues. Unconfirmed settings roll back automatically.

Protection, scheduled blocking, exit IPv4 verification and the LAN API are off on a fresh installation. **Save** stages edits. **Save & Apply** puts them into effect.

## Features

- **Proxy protection.** Block Internet access at startup, on a schedule, or when a proxy failure is confirmed. At the end of a scheduled block, access can resume if the checks have passed recently and all other block reasons have cleared.
- **Connection checks.** Official HTTPS is the default. You can use third-party HTTPS and optionally verify the exit IPv4 address.
- **Status and recovery.** See why traffic is blocked, view recent events, and test the current proxy settings. Resource usage is off on new installs.
- **Local control API.** Query status, set a timed block, and replace the UUID from LuCI. [API guide](docs/USAGE.en.md#local-api)

<a href="docs/images/luci-overview-en.png"><img src="docs/images/luci-overview-en.png" alt="Full Proxy Guard overview in LuCI with Internet status, settings, logs and the save controls" width="640"></a>

<a id="guide-requirements"></a>
<a id="guide-scope"></a>

## Compatibility and scope

Use LuCI with firewall4/nftables. Only traffic that actually crosses this router is covered. For example, return traffic can bypass a same-subnet gateway without NAT. Configured LAN, DNS and management exceptions remain available. See the [compatibility guide](docs/COMPATIBILITY.en.md) for forwarding modes and flow offload limits.

<a id="guide-docs"></a>

## Documentation

[User guide](docs/USER-GUIDE.en.md) · [Installation and removal](docs/USAGE.en.md) · [Troubleshooting and recovery](docs/RECOVERY.en.md) · [Build from source](docs/BUILDING.en.md) · [Privacy](docs/PRIVACY.en.md) · [PGHB heartbeat and diagnostics](docs/PGHB.en.md)

[MIT License](LICENSE) · [Third-party notices](docs/THIRD_PARTY_NOTICES.md) · [Disclaimer](docs/DISCLAIMER.en.md) · [Contributing](CONTRIBUTING.md)

[Proxy Guard 0.3 archive](archive/0.3/README.md)
