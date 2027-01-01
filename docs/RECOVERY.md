# Troubleshooting and recovery

[English](RECOVERY.md) · [简体中文](RECOVERY.zh-CN.md) · [日本語](RECOVERY.ja.md) · [Русский](RECOVERY.ru.md) · [فارسی](RECOVERY.fa.md)

**Stopping the Proxy Guard service can leave its firewall rules blocking traffic.** To remove these blocks, turn off Proxy Guard as described below.

[Disable protection to restore access](#disable)

## Lost access after applying settings?

If the confirmation window is still open, select **Restore previous settings now**. If you cannot reach LuCI, wait for the router to roll back. Closing the page leaves the timer running. A timeout or a router reboot before confirmation restores the previous settings. If the changes turned off the local API, rolling back does not restore the old API UUID.

If you already chose **Keep new settings**, use a separate management connection or the router console to turn off Proxy Guard as described below.

**Reload last confirmed settings** under **Configuration and diagnostics** loads the most recently confirmed settings, even if those are the ones you just kept. Choosing **Load into form** discards unsaved edits. Review the form and select **Save & Apply** to make changes take effect.

## Read the recovery status

On the overview, check **Internet access status** to see whether Proxy Guard is blocking traffic. If access is blocked, read **Reasons for blocking Internet access**, **Current status** and **What is needed to restore access**.

## Proxy Guard is still off after applying settings

Review the error and any pending edits, including changes in **Raw UCI configuration**. Under **Configuration and diagnostics**, run **Check current settings**. Select **Protect Internet access** in the form to include firewall checks.

Fix the errors, select **Enable Proxy Guard** again and click **Save & Apply**. If prompted, verify access before keeping the new settings.

[Form tests and official diagnostics](USER-GUIDE.md#test-current-proxy) · [Sharing a diagnostic report](PRIVACY.md)

## The menu or client is missing

Check that `luci-app-proxy-guard` is installed on this router and that installation completed without dependency errors. Sign in to LuCI again and look for **Proxy Guard** under **Services**. If detection fails, verify that the proxy client is installed and running. If several clients are installed, open **Failure protection and recovery** and select one under **Proxy client**.

## Why is confirmation unavailable?

Use the same LuCI session that applied the settings. Verification can take up to 120 seconds. Once it passes, you have 30 seconds to confirm. If the router can no longer verify the settings, **Keep new settings** becomes unavailable and the countdown continues.

Verified rules can still block access. Test from a protected device. If access is blocked unexpectedly, select **Restore previous settings now**. After rollback, run **Check current settings** and review the ingress device, flow offload and bridge warnings in [Protection mode prerequisites](COMPATIBILITY.md#requirements) before trying again.

<a id="still-online"></a>

## The proxy stopped but my device is still online

1. Under **General settings**, make sure **Enable Proxy Guard** is checked and review **Operating mode**. **Monitor only** records failures without blocking access. If you selected **Protect Internet access**, check the overview and **Event log**. A single failed routine check may be below the blocking threshold.
2. If the overview reports a block, compare the actual ingress, gateway and source addresses against the protected scope for each IP family. Check whether the traffic uses an allowed exception.

[Does traffic cross this router?](COMPATIBILITY.md#routes) · [Check your proxy client](COMPATIBILITY.md#clients)

## The proxy test passes, but Internet access is blocked

A manual test cannot lift a block. Check **Reasons for blocking Internet access** on the overview.

- For **Scheduled Internet blocking**, check the end time and UTC offset. Recovery checks must also pass.
- For a timed API block, wait for it to expire or have an authorized app cancel the request by ID.
- After a restart, wait for the proxy services to start, any configured delay to end and the required checks to pass. If protection rules remain unverified, read **Current status** before changing settings.
- After a firewall reload, access may pause until Proxy Guard verifies the forwarding path and renews the permit.
- After a PassWall restart, check that the active node and forwarding rules have recovered. [Reload Leak Protection](COMPATIBILITY.md#passwall-reload) can remain enabled. In TUN mode, check that the monitored interface is back up.

[Runtime log compatibility](LOG_COMPATIBILITY.md)

<a id="the-proxy-check-fails"></a>

## The proxy works but checks fail

<a id="client-checks"></a>

Compare **SOCKS5 port for checks** with the port the client listens on locally. When **Detect proxy and DNS ports automatically** is enabled, a detected SOCKS5 port takes priority.

If the SOCKS listener requires authentication, Proxy Guard checks the owner of the accepted connection on `127.0.0.1` before sending credentials. The socket must have the same UID as the check process. If verification fails, check the running client, its service account and the selected port. [Client identification](COMPATIBILITY.md#client-identity)

On the overview, check **Latest HTTPS connectivity check**, **Observed proxy exit** and **UDP proxy path check**. A skipped UDP check does not indicate a UDP failure. Open **Recent connectivity check details** under **Event log** for more information.

If a third-party HTTPS check succeeds but PGHB fails, open **Test proxy settings in this form** under **Configuration and diagnostics** and select **Run official HTTPS diagnostics**. It uses the settings already applied on the router.

[Port settings](USER-GUIDE.md#ports) · [Test proxy settings in this form](USER-GUIDE.md#test-current-proxy) · [Official HTTPS requirements](PGHB.md)

## IPv6 stays online or other devices lose access

Under **Protection scope**, check for whole subnets left by the wizard. Check **Protect IPv6 traffic** and whether your IPv6 prefix has changed. Selecting an IPv4 address does not add the device’s IPv6 addresses.

[Set up one device](GUIDED-SETUP.md#example)

<a id="disable"></a>

## Disable protection to restore access

On the Proxy Guard page in LuCI, open **General settings**, clear **Enable Proxy Guard** and select **Save & Apply**. Turning it off takes effect without a confirmation countdown. Check the overview for **Protection is turned off** and test access from a protected device.

If LuCI is unavailable, run the following commands as root on the router console. They first create a separate configuration backup under `/root/`. Check that the result shows `enabled` as `false` and `enforcement` as `off`, then test access from a protected device.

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
