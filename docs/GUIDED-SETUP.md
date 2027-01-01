# First configuration

[English](GUIDED-SETUP.md) · [简体中文](GUIDED-SETUP.zh-CN.md) · [日本語](GUIDED-SETUP.ja.md) · [Русский](GUIDED-SETUP.ru.md) · [فارسی](GUIDED-SETUP.fa.md)

[Installation](USAGE.md) · [Port settings](USER-GUIDE.md#ports) · [Troubleshooting and recovery](RECOVERY.md)

## Guided setup

Open **Services → Proxy Guard** in LuCI to start the wizard.

<a id="example"></a>

### Set up one device

| Setting | Example |
| --- | --- |
| **Networks to protect** | `br-lan` |
| **Preset** | **Monitor only** |
| **Proxy client** | PassWall |
| **SOCKS5 port for checks** | `1070` |
| **Protected IPv4 addresses and networks** | `192.0.2.100/32` |
| **IPv6 protection scope** | **Specify IPv6 addresses or networks** |
| **Protected IPv6 addresses and networks** | `2001:db8::100/128` |

To protect one device, replace any prefilled networks with its IPv4 and IPv6 addresses.

Selecting a device by IPv4 does not include its IPv6 traffic. If you choose **Leave IPv6 traffic unprotected**, that traffic can still pass during a block. Review your choice and tick **I have checked the IPv6 scope independently of IPv4**. Check the addresses again if your provider changes your IPv6 prefix.

### Apply the settings

Keep **Enable Proxy Guard** checked. The **Monitor only** preset logs failures without blocking Internet access. Check the selected client and the proxy and DNS ports, especially if you switched clients.

1. On the **Review settings** screen, check whether the local control API will be enabled after you apply the settings. Then select **Save & Apply**. The router checks the new settings for up to 120 seconds.
2. Once the checks pass, you have 30 seconds to select **Keep new settings**. In protection mode, test access from a protected device first. If access is blocked unexpectedly, select **Restore previous settings now**.

If the router needs to verify the rules again, the button to keep the settings is temporarily unavailable. The countdown continues even if you close LuCI. If the checks fail or you miss the deadline, the router restores the previous settings.

If you clear **Enable Proxy Guard** and select **Save & Apply**, Proxy Guard stops monitoring and removes its blocks without asking for confirmation.

To discard changes made in the wizard, choose **Exit without saving**. You can start again from **Configuration and diagnostics**.

- **Run setup wizard** opens the wizard with the settings in the form.
- **Restore defaults and set up again** → **Continue** opens the wizard with default settings.
- **Reload last confirmed settings** → **Load into form** replaces unsaved edits in the form with the last settings you confirmed. Review them and select **Save & Apply** to apply them. Loading the form alone leaves the running settings unchanged.

<a id="verify"></a>

## Check that protection works

1. In **Monitor only** mode, select **Test proxy settings in this form** under **Configuration and diagnostics**. This checks HTTPS through SOCKS5 using the settings in the form. It skips UDP and leaves protection unchanged.
2. Under **General settings**, keep **Enable Proxy Guard** checked and set **Operating mode** to **Protect Internet access**. Select **Save & Apply**. Check that the device can get online before selecting **Keep new settings**.
3. Keep a separate way to manage the router on the isolated test network. If the routing rules allow direct access to any Internet destination, check that it is reachable. Stop the test proxy. Once the overview shows **Internet access blocked**, verify that both new and existing connections are blocked for each protected IP version, including any normally direct traffic. Allowed LAN, DNS and management access should still work.
4. Restore the proxy. Compare the client’s connectivity with the overview and event log. A proxy outage alone can interrupt traffic, so loss of access by itself does not confirm blocking.

<a id="test-startup-protection"></a>

### [Test startup protection](USER-GUIDE.md#startup)

Both protection presets block Internet access at startup. **Protect Internet access** checks the proxy after the startup delay. **Protect and wait for the proxy** waits for the required proxy services, then checks the proxy after any configured recovery delay.

To test the second preset, choose it in the wizard, apply it and confirm. Keep a separate way to manage the router and reboot it. From a protected device, check that Internet access stays blocked until the proxy passes verification and any other blocks have cleared.

[Test proxy settings in this form](USER-GUIDE.md#test-current-proxy) · [Troubleshooting](RECOVERY.md)
