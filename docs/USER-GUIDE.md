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

Turn on **Enable protection** to run the plugin. The mode determines whether it may block traffic. The wizard’s **Enable after Save & Apply** checkbox controls the same switch.

- **Monitor only** records problems and leaves Internet access available.
- **Protect: block Internet traffic in both directions on failure** — Block Internet traffic for the selected addresses after a confirmed failure. Access returns when recovery checks pass and all other blocks have cleared.

<a id="startup"></a>

## Startup, schedules and monitoring

In Protect mode, Internet access starts blocked until the proxy passes its checks.

- **Default startup wait.** Checks start once the router has been up for 150 seconds by default. Restarting Proxy Guard does not restart this timer.
- **Boot protection.** The startup preset enables client service monitoring. Proxy Guard waits for the configured services to start, then applies the selected delay and checks for stable connectivity. This replaces the fixed wait.

**Scheduled protection** can block access every day or on selected weekdays. The schedule uses a fixed UTC offset, initially UTC+00:00. A schedule only takes effect with the main switch on in Protect mode. Check the UTC offset before setting local times.

Service and log monitoring can trigger recovery checks when the client restarts. The watchdog monitors Proxy Guard itself.

<a id="ports"></a>

## Port settings

Enable **Monitor proxy client services**, then **Use detected client listener ports**. For manual entry, turn off automatic port selection.

| Setting | Which port to use |
| --- | --- |
| **Local SOCKS port** | Use the client’s local SOCKS5 port on `127.0.0.1`. Probes never fall back to a direct connection. |
| **Local proxy ingress ports** | Router ports devices use to reach the proxy directly. During a block, Proxy Guard blocks these ports too. |
| **DNS redirect destination ports** | Use the actual DNS redirect destination, usually `53`. Only redirects to local or allowed LAN DNS are exempt. Keep these ports separate from proxy ingress. |
| **UDP check target port** | Remote port for the optional DNS probe via SOCKS5 UDP. The result covers this target only. Failure counts against the check round. |

<a id="advanced-settings"></a>

## Test current proxy

In LuCI, Test current proxy uses the unsaved form settings through SOCKS. It reports the result, latency and available exit IPv4. Only Save & Apply changes configuration and enforcement.

Under **Configuration and diagnostics**, open **Test current proxy**, then click **Run detailed diagnostics**. This action uses the applied proxy settings to send one `/f` request through local SOCKS and display the `X-PGHB-*` response headers. [PGHB heartbeat and diagnostics](PGHB.md)

**A passing “Test current proxy” result confirms the test traffic only.** A schedule, API request or separate failed health check can still keep protection blocking.

| Setting | What it controls |
| --- | --- |
| Connection check mode | Uses the fixed official HTTPS heartbeat by default or the configured third-party HTTPS targets. Both use local SOCKS. |
| Exit IPv4 verification and source | Off by default. When enabled, the official PGHB response supplies the address by default, even with third-party HTTPS checks selected. A third-party IP lookup uses its backup only after the primary times out. |
| Detailed diagnostics | An on-demand request to PGHB `/f` from LuCI. The local API diagnostics endpoint uses PGHB `/` by default and can be set to `/f`. |

<a id="https-targets"></a>

### Third-party HTTPS targets

For third-party HTTPS, configure 2–4 targets, one per entry, in the form `https://host/path|status`. The expected HTTP status must be 200–299. The default entries are shown below.

```text
https://www.gstatic.com/generate_204|204
https://connectivity-check.ubuntu.com/|204
```

An ordinary third-party round needs at least one successful target by default. Sensitive rounds require every configured target to pass.

<a id="guide-options"></a>

## Detection and recovery settings

By default, Proxy Guard checks HTTPS through local SOCKS. To test UDP separately, enable the UDP path check. A failed UDP probe fails the round. Blocking IPv6 traffic does not verify the proxy’s IPv6 exit.

In Protect mode, consecutive failed rounds trigger a block at the configured threshold. Service or log events and access permit expiry can interrupt access sooner. The check interval alone does not determine the delay.

| Stage | Can the device go online? |
| --- | --- |
| Sensitive checks | Access stays blocked while the plugin checks that the service and proxy have recovered. |
| Enhanced monitoring after recovery | Access is open. Checks can run more often. A new confirmed failure triggers another block. |

<details>
<summary>Advanced settings and retry rules</summary>

| Parameter | Official HTTPS | Third-party HTTPS | Purpose |
| --- | --- | --- | --- |
| Interval | 3 s | 10 s | Wait after a request or round. |
| Timeout | 2 s | 4 s per target | Maximum wait for a response. |
| Consecutive failures | 2 requests | 3 rounds | Threshold for blocking. |
| Consecutive successes | 2 requests | 2 rounds | Threshold for recovery. |
| Sensitive check interval | 1 s | 1 s | Used during sensitive checking and observation when client monitoring is enabled. |

Changing only the check interval updates the running monitor. Existing access permits keep their expiry. Changing the local SOCKS connection, expected exit IPv4, or protected scope triggers fresh verification.

### Timeouts and exit IPv4 checks

The default third-party targets are gstatic and Ubuntu. If an official HTTPS request times out while an access permit is valid, the router can retry once through the same SOCKS proxy. Two timeouts in that round count as one failure. The retry does not extend the permit.

When both third-party text-IP lookups time out, the lookup alone does not trigger blocking if connectivity checks pass and no IP mismatch remains unresolved. The default primary `https://api.ipify.org/` falls back to `https://4.ident.me/` on timeout. If a custom primary has no backup, a timeout counts as verification unavailable and follows the configured mode and failure threshold. A previously observed mismatch still needs a matching IPv4 to recover.

</details>

## Blocking and recovery

An **access permit** lets the firewall pass protected traffic for a limited time. Even after a successful check, wait until the overview shows that access is allowed.

On the overview, **Waiting for a new access permit** means the proxy check passed but the firewall has yet to restore Internet access.

The overview lists all active blocks. A failed check below the threshold can leave access open.

If a scheduled block, an API block and a failed health check overlap, access resumes after all active reasons have cleared.

Before a scheduled block ends, the router checks the proxy through local SOCKS. If that result is still valid and all other block reasons have cleared, access can resume at the scheduled end.

The local API uses a UUID displayed in LuCI. It is disabled by default. [Local API requests](API.md)

Open **Event log** to see recent checks and recovery history.

**Stopping the Proxy Guard service can leave its firewall rules blocking traffic.** To release the block, explicitly disable protection or follow the [recovery procedure](RECOVERY.md).

<a id="guarded-suspend"></a>

<details>
<summary>Suspend and resume</summary>

On a router that supports sleep, enable protection mode and make sure you can wake the router. To suspend it, run `/etc/init.d/proxy-guard suspend` as root. The default is `mem`. You can also specify `standby` or `freeze` if the kernel supports it. If Proxy Guard cannot revoke the current permission, the command cancels the request.

On systems using `pm-utils`, the included hook runs automatically. After wake or cancellation, protected traffic waits for fresh checks. A script that writes directly to `/sys/power/state` bypasses advance notification. Use the command above in that script to cover short sleeps.

</details>

<a id="guide-editions"></a>

<a id="guide-docs"></a>

[README](../README.md) · [GitHub Releases](https://github.com/beezcheyenna/Proxy-Guard/releases) · [Troubleshooting](RECOVERY.md)
