# Troubleshooting and recovery

[English](RECOVERY.md) · [简体中文](RECOVERY.zh-CN.md) · [日本語](RECOVERY.ja.md) · [Русский](RECOVERY.ru.md) · [فارسی](RECOVERY.fa.md)

**Stopping the Proxy Guard service can leave its firewall rules blocking traffic.** Use the explicit disable procedure below to release the plugin’s block.

[Disable protection to restore access](#disable)

## Lost access after applying settings?

If you have not confirmed the new settings, wait for the countdown to end. A timeout or reboot before confirmation restores the previous settings. If you already confirmed, use the router console or a separate management connection to disable protection as described below.

## Read the recovery status

Check **Internet access** for the current enforcement state. **Current protection reason** and **Access recovery** explain the next step. If the rules need verification, use **Check settings and runtime environment** under **Configuration and diagnostics**. Use **Test current proxy** to check the SOCKS route separately.

## The menu or client is missing

Check that `luci-app-proxy-guard` is installed on this router and that installation completed without dependency errors. Sign in to LuCI again and check Services. If detection fails, verify that the proxy client is installed and running. Select it manually when several clients are installed.

## Why is confirmation unavailable?

Run **Check settings and runtime environment**. Review the ingress device, flow offload and bridge warnings in [Before enabling protection](COMPATIBILITY.md#requirements). The countdown continues while rules are unverified. If it expires, let the router roll back and resolve the warning before trying again.

<a id="still-online"></a>

## The proxy stopped but my device is still online

1. Check the main switch and operating mode. Monitor only records failures. In Protect mode, check the overview and event log for a confirmed failure. A single failed probe may still be below the threshold.
2. If the overview reports a block, compare the actual ingress, gateway and source addresses against the protected scope for each IP family. Check whether the traffic uses an allowed exception.

[Does traffic cross this router?](COMPATIBILITY.md#routes) · [Check your proxy client](COMPATIBILITY.md#clients)

## The proxy test passes, but Internet access is blocked

Check the active blocks on the overview. A manual test does not clear a failed background check.

For a scheduled block, check the end time and UTC offset. For an API block, wait for it to expire or cancel it from an authorized caller. Access resumes once all active block reasons have cleared.

After a restart, the client services may still be starting. Wait for the configured delay and the required consecutive successes. If the firewall is still verifying rules, review its warning before making further changes.

[Runtime log compatibility](LOG_COMPATIBILITY.md)

<a id="the-proxy-check-fails"></a>

## The proxy works but checks fail

Compare the configured SOCKS5 port with the listener on the router. Check the event log for HTTPS timeouts, an unexpected exit IPv4 or a failed optional UDP check.

[Port settings](USER-GUIDE.md#ports) · [Test current proxy](USER-GUIDE.md#test-current-proxy)

## IPv6 stays online or other devices lose access

Check for broad entries left by the wizard or a changed IPv6 prefix. Selecting an IPv4 address does not add the device’s IPv6 addresses.

[Set up one device](GUIDED-SETUP.md#example)

<a id="disable"></a>

## Disable protection to restore access

To release the plugin’s block from LuCI, clear **Enable protection** under **General settings** and click **Save & Apply**. Verify that protection is off on the overview.

If you can reach the console and need to explicitly disable protection, run the commands below on the router. Each run first creates a separate configuration backup under `/root/`. Confirm the reported enforcement is off and test access from a protected client.

```sh
umask 077
backup=$(mktemp /root/proxy_guard.before-recovery.XXXXXX) &&
cp /etc/config/proxy_guard "$backup" &&
uci set proxy_guard.main.enabled='0' &&
uci commit proxy_guard &&
printf '%s\n' '{}' | ucode /usr/lib/proxy-guard/setup-lock.uc apply &&
/etc/init.d/proxy-guard restart &&
ubus call proxy_guard status
```

[Installation](USAGE.md) · [Check that protection works](GUIDED-SETUP.md#verify) · [Privacy](PRIVACY.md)
