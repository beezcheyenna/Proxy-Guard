# Installation and use

[English](USAGE.md) · [简体中文](USAGE.zh-CN.md) · [日本語](USAGE.ja.md) · [Русский](USAGE.ru.md) · [فارسی](USAGE.fa.md)

[Quick setup](GUIDED-SETUP.md) · [Troubleshooting](RECOVERY.md) · [Build from source](BUILDING.md)

<a id="choose-package"></a>

## Which package do I need?

Match the package to your firmware and the exact architecture name. Use IPK for opkg or APK for apk. Install dependencies from the matching firmware feeds.

## Download and verify

[GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases)

Download the package and `SHA256SUMS` from the same release. For APK, also download `proxy-guard-local.pem`.

These examples use the `x86_64` packages for 2.0.0. Use the filename you downloaded in both `PG_PACKAGE` and the install command.

```sh
PG_PACKAGE=luci-app-proxy-guard_2.0.0-8_x86_64.ipk
# PG_PACKAGE=luci-app-proxy-guard-2.0.0-r8_x86_64.apk
awk -v f="$PG_PACKAGE" '$2 == f { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS > SHA256SUMS.selected &&
sha256sum -c SHA256SUMS.selected
```

The selected file should show `OK`. If you use `shasum`, run `shasum -a 256 "$PG_PACKAGE"` and compare the full digest with the matching entry in `SHA256SUMS`.

SHA256 checks file integrity against this list. Verify the publisher separately and get the list and the package from the same trusted release. On apk firmware, install the matching dependencies first when working offline.

For APK, verify `proxy-guard-local.pem` against the same checksum list before importing it. The package manager uses this key to verify the signature.

```sh
awk '$2 == "proxy-guard-local.pem" { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS > SHA256SUMS.key &&
sha256sum -c SHA256SUMS.key
```

<a id="installation"></a>

<a id="install-and-remove"></a>

## Install the package

Place the verified files in `/tmp` on the router. Run the command for your package format as root.

### IPK (opkg)

```sh
opkg install /tmp/luci-app-proxy-guard_2.0.0-8_x86_64.ipk
```

### APK (apk)

Install the key first. For offline installation with all dependencies available locally, use `apk --no-network add`.

```sh
mkdir -p /etc/apk/keys &&
cp /tmp/proxy-guard-local.pem /etc/apk/keys/proxy-guard-local.pem &&
chmod 0644 /etc/apk/keys/proxy-guard-local.pem &&
apk add /tmp/luci-app-proxy-guard-2.0.0-r8_x86_64.apk
```

<a id="guide-setup"></a>

## First configuration

Open **Services → Proxy Guard** in LuCI to start the wizard.

[Quick setup](GUIDED-SETUP.md) · [Check that protection works](GUIDED-SETUP.md#verify) · [Protection mode prerequisites](COMPATIBILITY.md#requirements)

**Stopping the Proxy Guard service can leave its firewall rules blocking traffic.** To release the block, explicitly disable protection or follow the [recovery procedure](RECOVERY.md).

## Upgrade

Before upgrading, back up your configuration and install the matching package. Reopen Proxy Guard in LuCI and check your saved settings and protection scope.

## Uninstall

Run only the line for your package manager.

```sh
opkg remove luci-app-proxy-guard
apk --no-network del luci-app-proxy-guard
```

<a id="test-current-proxy"></a>
<a id="guarded-suspend"></a>
<a id="local-api"></a>
<a id="api-status"></a>
<a id="read-the-protection-status"></a>
<a id="api-diagnostics"></a>
<a id="run-diagnostics"></a>
<a id="api-block"></a>
<a id="start-a-timed-block"></a>
<a id="api-cancel"></a>
<a id="cancel-a-timed-block"></a>
<a id="common-errors"></a>
<a id="test-startup-protection"></a>

[Test current proxy](USER-GUIDE.md#test-current-proxy) · [Test startup protection](GUIDED-SETUP.md#test-startup-protection) · [Suspend and resume](USER-GUIDE.md#guarded-suspend) · [Local API](API.md)

[User guide](USER-GUIDE.md) · [Troubleshooting and recovery](RECOVERY.md)
