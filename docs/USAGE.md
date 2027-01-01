# Installation and use

[English](USAGE.md) · [简体中文](USAGE.zh-CN.md) · [日本語](USAGE.ja.md) · [Русский](USAGE.ru.md) · [فارسی](USAGE.fa.md)

[Quick setup](GUIDED-SETUP.md) · [Troubleshooting](RECOVERY.md) · [Build from source](BUILDING.md)

<a id="choose-package"></a>

## Which package do I need?

Use IPK for opkg or APK for apk. Match the full architecture name to your firmware and use its feeds for dependencies.

**Architecture names you may see**

`x86_64` · `aarch64_generic` · `aarch64_cortex-a53` · `aarch64_cortex-a72` · `aarch64_cortex-a76`

## Download and verify

[GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases)

Download the package and `SHA256SUMS` from the same release. For APK, also download `proxy-guard-local.pem`.

Use the downloaded filename in `PG_PACKAGE` and the install command. [Tested firmware and packages](TEST-MATRIX.md#r8)

```sh
PG_PACKAGE=luci-app-proxy-guard_2.1.0-8_x86_64.ipk
# PG_PACKAGE=luci-app-proxy-guard-2.1.0-r8_x86_64.apk
awk -v f="$PG_PACKAGE" '$2 == f { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS > SHA256SUMS.selected &&
sha256sum -c SHA256SUMS.selected
```

The selected file should show `OK`. If you use `shasum`, run `shasum -a 256 "$PG_PACKAGE"` and compare the full digest with the matching entry in `SHA256SUMS`.

SHA-256 verifies that the file matches the checksum list. Verify the publisher separately.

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
opkg install /tmp/luci-app-proxy-guard_2.1.0-8_x86_64.ipk
```

### APK (apk)

Install the key first. For offline installation with all dependencies available locally, use `apk --no-network add`.

```sh
mkdir -p /etc/apk/keys &&
cp /tmp/proxy-guard-local.pem /etc/apk/keys/proxy-guard-local.pem &&
chmod 0644 /etc/apk/keys/proxy-guard-local.pem &&
apk add /tmp/luci-app-proxy-guard-2.1.0-r8_x86_64.apk
```

<a id="guide-setup"></a>

## First configuration

Open **Services → Proxy Guard** in LuCI to start the wizard.

Select **Enable Proxy Guard** and **Monitor only**. Follow the [setup guide](GUIDED-SETUP.md) to choose the protected addresses and confirm the settings.

[Check that protection works](GUIDED-SETUP.md#verify) · [Protection mode prerequisites](COMPATIBILITY.md#requirements)

**Stopping the Proxy Guard service can leave its firewall rules blocking traffic.** To remove the plugin’s blocks, open **General settings**, clear **Enable Proxy Guard** and click **Save & Apply**. If you cannot reach LuCI, follow the [recovery procedure](RECOVERY.md).

## Upgrade

On the six `x86_64` builds tested, upgrading directly from 2.0.1 r2 to 2.1.0 r8 preserved existing settings. There was no need to uninstall Proxy Guard or install 2.0.2 first. New connections may briefly fail during the upgrade. Connectivity returned automatically in all six tests.

On OpenWrt 24.10.8 and iStoreOS 24.10.8 (`x86_64` IPK), upgrades from 2.1.0 r1 and r7 to r8 preserved custom settings. [Tested upgrade paths](TEST-MATRIX.md#install)

Before upgrading, finish any pending confirmation or rollback and back up the router configuration. In **Raw UCI configuration**, **Download editor contents** includes unsaved edits and any secrets you typed. Hidden values remain placeholders, so this file alone may be insufficient for recovery.

Install the matching package. Reopen Proxy Guard in LuCI and check your saved settings and protection scope.

- **PassWall** — You can keep [Reload Leak Protection](COMPATIBILITY.md#passwall-reload) enabled. After a restart or reload, wait for the forwarding rules and the proxy connection to pass verification.
- **API clients** — If [`GET /status`](API.md#api-access) returns `403 lan_required`, check the router’s return route to the caller. The same source restrictions now apply to all endpoints.
- [PGHB](PGHB.md#validation) requires TLS 1.3 for both connectivity and exit IPv4 checks. If protection is active, leave it on and select **[Test proxy settings in this form](USER-GUIDE.md#test-current-proxy)**. Before enabling protection for the first time, test in **Monitor only**.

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

[Test proxy settings in this form](USER-GUIDE.md#test-current-proxy) · [Test startup protection](GUIDED-SETUP.md#test-startup-protection) · [Suspend and resume](USER-GUIDE.md#guarded-suspend) · [Local API](API.md)

[User guide](USER-GUIDE.md) · [Troubleshooting and recovery](RECOVERY.md)
