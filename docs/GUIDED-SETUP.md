# First configuration

[English](GUIDED-SETUP.md) · [简体中文](GUIDED-SETUP.zh-CN.md) · [日本語](GUIDED-SETUP.ja.md) · [Русский](GUIDED-SETUP.ru.md) · [فارسی](GUIDED-SETUP.fa.md)

[Installation](USAGE.md) · [Port settings](USER-GUIDE.md#ports) · [Troubleshooting and recovery](RECOVERY.md)

## Guided setup

Open **Services → Proxy Guard** in LuCI to start the wizard.

<a id="example"></a>

### Set up one device

| Setting | Example |
| --- | --- |
| **Ingress devices** | `br-lan` |
| **Proxy client** | PassWall |
| **Preset** | **Monitor only** |
| **Local SOCKS port** | `1070` |
| **Protected IPv4 addresses** | `192.0.2.100/32` |
| **IPv6 protection scope** | **Specify IPv6 addresses or prefixes** · `2001:db8::100/128` |

The wizard may prefill entire networks. For one device, replace those entries in the protected address lists. Appending an address leaves the existing ranges active. IPv4 and IPv6 are matched independently.

Excluding IPv6 leaves that traffic unprotected. Review the scope and select **I have checked the IPv6 scope independently of IPv4**.

### Apply the settings

Keep **Enable after Save & Apply** checked. With **Monitor only** selected, the plugin records failures without blocking Internet access. Review the detected client and ports before applying.

Use **Save & Apply**. After the self-check, confirm within 30 seconds. If verification is pending, the confirmation button stays disabled and the countdown continues. A failed self-check or a timeout restores the previous settings even if LuCI is closed.

Run the wizard again from **Configuration and diagnostics**. You can also load the last confirmed settings or prepare defaults for review.

<a id="verify"></a>

## Check that protection works

1. Check the SOCKS path in Monitor only. To test blocking, keep **Enable protection** on, select **Protect: block Internet traffic in both directions on failure**, apply and confirm.
2. In an isolated network, keep management access and pause the test proxy. Once the overview reports a block, check both new and established connections for each protected address family. Configured LAN, DNS and management exceptions should remain available.
3. Restore the proxy. Compare the client’s connectivity with the overview and event log. A proxy outage alone can interrupt traffic, so loss of access by itself does not confirm blocking.

<a id="test-startup-protection"></a>

### [Test startup protection](USER-GUIDE.md#startup)

To test boot protection, apply and confirm the startup preset. Keep a separate management path open and reboot the router. Check from a protected device that Internet access stays blocked until recovery checks pass.

[Test current proxy](USER-GUIDE.md#test-current-proxy) · [Troubleshooting](RECOVERY.md)
