# User guide

[English](USER-GUIDE.md) · [简体中文](USER-GUIDE.zh-CN.md) · [日本語](USER-GUIDE.ja.md) · [Русский](USER-GUIDE.ru.md) · [فارسی](USER-GUIDE.fa.md)

<a id="guide-setup"></a>

<a id="first-configuration"></a>

[Installation](USAGE.md) · [Quick setup](GUIDED-SETUP.md) · [Check that protection works](GUIDED-SETUP.md#verify)

<a id="guide-requirements"></a>

<a id="system-requirements-and-scope"></a>

<a id="guide-scope"></a>

[Protection mode prerequisites](COMPATIBILITY.md#requirements) · [Traffic paths and secondary gateways](COMPATIBILITY.md#routes) · [Node switching in PassWall and PassWall2](COMPATIBILITY.md#passwall--passwall2)

## Protection modes

In **General settings**, select **Enable Proxy Guard** and choose an **Operating mode**. The wizard uses the same switch and lets you choose a **Preset**.

- **Monitor only** logs problems without blocking Internet access.
- **Protect Internet access** blocks Internet traffic in both directions for the selected addresses on confirmed failure. Access resumes when recovery checks pass and all other blocks clear.

Select **Save & Apply**. If prompted, check whether the current access status is what you expect. Verified rules can still block access. Select **Keep new settings** only if the result is correct. Otherwise select **Restore previous settings now** or let the countdown expire.

Before replacing the form, copy any unsaved edits you want to keep. Select **Reload last confirmed settings**, then **Load into form**. The running settings stay unchanged until you select **Save & Apply**.

<a id="startup"></a>

## Startup, schedules and monitoring

In protection mode, both startup options block Internet access for protected devices until the proxy passes verification.

- **Start checks this many seconds after boot** sets a fixed delay. By default, checks begin 150 seconds after the router boots. Restarting Proxy Guard does not restart this timer.
- **Protect and wait for the proxy** in the wizard turns on **Monitor proxy client services** and **Enable boot protection**. Proxy Guard waits for all required services to start, then waits for the configured recovery delay if enabled and checks the proxy. This replaces the fixed delay.

Under **Scheduled Internet blocking**, select **Enable scheduled Internet blocking** and choose every day or specific weekdays. With Proxy Guard on in protection mode, the schedule blocks Internet access even when the proxy works. **Monitor only** leaves scheduled blocks inactive. Check the fixed UTC offset (default UTC+00:00) before entering local times. An overnight block belongs to its start day.

Service and log monitoring can trigger recovery checks when the client restarts. The watchdog monitors Proxy Guard itself.

<a id="process-exits"></a>

In **Protect Internet access** mode, enable **Monitor proxy client services** and choose when a service stop or restart should block Internet access.

- **Any service** (default) triggers if any monitored service stops or restarts.
- **All configured services** triggers if all required services are down or the same check detects that all of them have restarted.

With **Any service**, a monitored TUN interface going down or being removed can block access even if the proxy core is still running. With either trigger, Proxy Guard can block access if the client’s supervisor exits.

Proxy Guard can act as soon as it detects that a monitored process is exiting or has a pending `SIGKILL`. These signals can revoke access, but restoring it requires fresh checks. Independent connectivity checks and client log events can also trigger a block.

<a id="ports"></a>

## Port settings

Under **Failure protection and recovery**, turn on **Monitor proxy client services**, then **Detect proxy and DNS ports automatically**. The detected SOCKS5 port takes priority. Detected proxy and DNS ports are added to the manual lists. For manual settings only, turn off automatic detection.

| Setting | Which port to use |
| --- | --- |
| **SOCKS5 port for checks** | Use the client’s local SOCKS5 port on `127.0.0.1` (default `1070`). Probes never fall back to a direct connection. |
| **Local proxy ports to block** | Router ports devices use to reach the proxy directly. During a block, Proxy Guard blocks these ports too. |
| **Redirected DNS ports** | Use the actual DNS redirect destination, usually `53`. Only redirects to local or allowed LAN DNS are exempt. Keep these ports separate from proxy ingress. |
| **UDP check target port** | Remote port for the optional DNS probe via SOCKS5 UDP. The result covers this target only. Failure counts against the check round. |

<a id="advanced-settings"></a>

<a id="test-current-proxy"></a>

## Test proxy settings in this form

In LuCI, open **Configuration and diagnostics**.

1. Select **Check current settings** to check the form and local environment without saving or connecting to the Internet. To include firewall checks, select **Protect Internet access** in the form first. You can leave the change unapplied.
2. Select **Test proxy settings in this form** to test HTTPS through SOCKS with the form values, including unsaved edits. The result shows connectivity, elapsed time and, if enabled, exit IPv4 verification. This test skips UDP and leaves protection unchanged.
3. In the test dialog, select **Run official HTTPS diagnostics** to send one request to PGHB `/f` through local SOCKS and display the `X-PGHB-*` response headers. This uses the **applied** proxy settings, even if routine checks use third-party sites. [PGHB heartbeat and diagnostics](PGHB.md)

Each HTTPS time includes the connection to the local SOCKS proxy, TLS negotiation and the HTTP exchange. It measures the full request, so it can exceed the network round-trip time.

**A successful manual test does not lift a block.** Check **Internet access status** on the overview.

To share a report, choose **View sanitized diagnostic report** and review it before sharing. In **Raw UCI configuration**, **Download editor contents** includes unsaved edits and any secrets you typed. Hidden values remain placeholders, so the file may be incomplete for recovery.

| Setting | What it controls |
| --- | --- |
| Connection check method | Uses the fixed official HTTPS heartbeat by default or the configured third-party HTTPS targets. Both use local SOCKS. |
| Verify proxy exit IPv4 | Off by default. **Exit IPv4 lookup method** defaults to official PGHB even with third-party HTTPS checks. A third-party lookup uses its backup only when the primary times out. |
| Official endpoint for API diagnostics | The API defaults to **Standard heartbeat** (`/`). Choose **Detailed diagnostics** for `/f`. Manual diagnostics in LuCI always use `/f`. |

Before you first enable protection with PGHB, test the proxy in **Monitor only**. PGHB requires TLS 1.3 even if you use it only for exit IPv4 checks. Repeated failures can block access.

HTTPS checks and exit IP lookups prefer ECH and HTTP/2. Third-party services can also use TLS 1.2. [Connection details](PGHB.md) · [DNS queries](PRIVACY.md#ech)

<a id="https-targets"></a>

### Third-party HTTPS targets

For third-party HTTPS, configure 2–4 targets, one per entry, in the form `https://host/path|status`. The expected HTTP status must be 200–299. The default entries are shown below.

```text
https://www.gstatic.com/generate_204|204
https://connectivity-check.ubuntu.com/|204
```

By default, one successful target is enough for a routine round. All targets must pass during enhanced monitoring and recovery checks around the end of a scheduled block.

<a id="guide-options"></a>

## Detection and recovery settings

The HTTPS tests in **Connection checks** use local SOCKS. For UDP, go to **Failure protection and recovery**, select **Verify UDP through the proxy** and enter the IPv4 address of a DNS server that responds through the proxy. A failed UDP check fails the round. A skipped check provides no UDP result. Blocking IPv6 traffic does not verify the proxy’s IPv6 exit.

In protection mode, the configured failure threshold applies to routine checks. During enhanced monitoring, a confirmed failure can block access immediately. Service or log events and permit expiry can also interrupt access sooner. The check interval alone does not determine how quickly access is blocked.

In protection mode, an exit IPv4 mismatch immediately blocks access if verification is on. Check **Expected proxy exit IPv4** when you change servers. Access resumes only after a match and once all other blocks clear.

| Stage | Can the device go online? |
| --- | --- |
| Recovery verification | Access stays blocked while the plugin checks that the service and proxy have recovered. |
| Enhanced monitoring once access resumes | Access is open. Checks can run more often. A new confirmed failure triggers another block. |

<details>
<summary>Advanced settings and retry rules</summary>

| Parameter | Official HTTPS | Third-party HTTPS | Purpose |
| --- | --- | --- | --- |
| Interval | 3 s | 10 s | Wait after a request or round. |
| Timeout | 2 s | 4 s per target | Maximum wait for a response. |
| Consecutive failures | 2 requests | 3 rounds | Threshold for routine checks. |
| Consecutive successes | 2 requests | 2 rounds | Threshold for recovery. |
| Check interval during enhanced monitoring (seconds) | 1 s | 1 s | Used during recovery verification and enhanced monitoring when client service monitoring is enabled. |

Changing only the check interval updates the running monitor. Existing access permits keep their expiry. Changing the local SOCKS connection, expected exit IPv4, or protected scope triggers fresh verification.

### Timeouts and exit IPv4 checks

If an official HTTPS request times out while an access permit is valid, the router can retry once through the same SOCKS proxy. Two timeouts in that round count as one failure. The retry does not extend the permit.

| Third-party exit IPv4 lookup | Effect in protection mode |
| --- | --- |
| The primary service times out | Try the backup if configured. The defaults are `https://api.ipify.org/` and then `https://4.ident.me/`. |
| Both lookups time out but connectivity checks pass | The current permit stays valid until it expires. A timeout cannot renew it or lift an existing block. |
| The permit expires | Access is blocked until the required checks pass again. |
| The exit IPv4 differs from the expected address | Access is blocked immediately. Recovery requires a matching IPv4 address and all other blocks to clear. |
| A custom primary times out with no backup configured | The result is unverified. The configured failure threshold applies. |

</details>

## Blocking and recovery

An **access permit** lets the firewall pass protected traffic for a limited time. After a successful check, look for **Internet access allowed** on the overview, then try connecting from a protected device.

**Waiting for a new access permit** means the firewall has yet to allow access. Check **Current status** and **What is needed to restore access**.

See **Reasons for blocking Internet access** for active blocks. Scheduled blocks, timed API blocks and failures can overlap. Access resumes only when all causes clear.

Before a scheduled block ends, the router checks the proxy through local SOCKS. If that result is still valid and all other block reasons have cleared, access can resume at the scheduled end.

The local API is disabled by default. Keep the **API UUID** private and hide it in logs and screenshots before sharing. [Local API requests](API.md)

Under **Event log**, open **Recent connectivity check details** or **Recovery history**.

**Stopping the Proxy Guard service can leave its firewall rules blocking traffic.** To remove these blocks, clear **Enable Proxy Guard** in **General settings** and select **Save & Apply**, or follow the [recovery procedure](RECOVERY.md).

<a id="guarded-suspend"></a>

<details>
<summary>Suspend and resume</summary>

On a router that supports sleep, enable protection mode and make sure you can wake the router. To suspend it, run `/etc/init.d/proxy-guard suspend` as root. The default is `mem`. You can also specify `standby` or `freeze` if the kernel supports it. If Proxy Guard cannot revoke the current permission, the command cancels the request.

On systems using `pm-utils`, the included hook runs automatically. After wake or cancellation, protected traffic waits for fresh checks. A script that writes directly to `/sys/power/state` bypasses advance notification. Use the command above in that script to cover short sleeps.

</details>

<a id="guide-editions"></a>

<a id="guide-docs"></a>

[README](../README.md) · [GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases) · [Troubleshooting](RECOVERY.md)
