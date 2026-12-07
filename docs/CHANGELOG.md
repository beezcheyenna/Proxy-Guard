# Changelog

[English](CHANGELOG.md) · [简体中文](CHANGELOG.zh-CN.md) · [日本語](CHANGELOG.ja.md) · [Русский](CHANGELOG.ru.md) · [فارسی](CHANGELOG.fa.md)

[Home](../README.md) · [User guide](USER-GUIDE.en.md)

## 1.0.2

### r1

- On supported nftables configurations, fix a brief window where traffic that requires the proxy could go direct while PassWall or PassWall2 switches nodes. Protected Internet access resumes after Proxy Guard verifies the new forwarding rules and proxy connection. (#1)
- When checking a first save, Proxy Guard gives a running firewall installation time to finish within the existing setup deadline. An explicit service stop still cancels an unconfirmed change.
- If a service check runs late and its firewall permission is still valid, monitoring continues. If the permission has expired, traffic stays blocked until a new check succeeds.
- On routers with large PassWall address lists, Proxy Guard now skips the address-list preamble when checking traffic rules. It also retries address-list updates if another rule check is running.
- A temporary listener change during a node switch no longer starts the boot wait again. The event log names the proxy client whose firewall events could not be verified.
- Access checks read the plugin’s firewall rules separately from the list of tables. This reduces the work needed to renew a permit on routers with large proxy rule sets.

## 1.0.1

### r1

- Official HTTPS checks now start renewing access earlier, leaving time for a retry when the firewall is busy. The permit still expires at the deadline set by the successful check.
- Saving changes to debug logging, the log size limit or the resource display lets a valid check finish. Changing the SOCKS connection, expected exit IPv4 or protected scope starts a fresh check.
- With scheduled protection enabled, Proxy Guard clears the old permits after a clock jump before restoring access. A delayed cleanup can no longer cut off a connection that has just recovered. The recovery history keeps events in the order they happened even if the clock moves backward.
- When the proxy check has passed and access is waiting on a firewall permit, the overview shows **Waiting for a new access permit**. A block event records zero seconds remaining once the permit has been revoked.
- Returning to the overview now loads the router’s current status and discards a reply left over from the previous view. Long tab names and buttons wrap on narrow screens.
- The overview shows the installed version below the clear-log button, even when the monitoring service is stopped.

## 1.0.0 (r15)

### r15

- The overview shows Internet access and the current protection reason. It reads the router’s status once a second while visible, pauses in the background, and refreshes immediately when the tab becomes visible again. Resource usage is off on new installs and after restoring defaults.
- Select **Replace UUID** beside **Copy UUID** in the local API tab. The previous UUID expires immediately. Active timed blocks keep their original expiry and can be cancelled with the new UUID.
- When an official HTTPS check times out while an access permit is still valid, Proxy Guard can retry through the same local proxy. A confirmed outage or a confirmed exit IPv4 mismatch still triggers protection.
- Checks run before a scheduled block ends. With a recent healthy result and all other block reasons cleared, access can resume at the scheduled end.
- Changes to the check interval take effect in the running monitor. Changing the SOCKS connection, expected exit or protection scope runs a fresh check.
- Event log write failures produce a separate warning. If the monitored proxy log loses its startup record, recovery waits for the required services and a new successful check.
- A brief firewall lock wait can be retried before the next network check. Regular renewals change scheduled rules less often. A delayed permit update uses the expiry of that check result.
- Settings recovery is more reliable after an interrupted confirmation or package change. If an automatically detected IPv6 prefix changes, the status asks you to review the protected range.

<a id="release-history"></a>

## 1.0.0

### r8 local API

- Authenticate direct HTTPS requests with a UUID generated in LuCI. Turning the API off and on rotates the UUID.
- Return status, diagnostics and timed-block results in one request. Show authenticated request UUIDs in the administrator event log.

### r7 fixes

- Retry brief firewall4 lock contention during permission renewal to avoid unnecessary interruptions. If the four-second service permit still expires, protected traffic is blocked.
- Recheck live enforcement in the 30-second confirmation dialog. Keep is disabled while rules need verification. The original deadline still applies and unconfirmed settings roll back.

### 1.0 changes

- Provide one LuCI application with an optional authenticated local API.
- Default to the fixed official HTTPS endpoint, with no URL to enter. Third-party website checks remain selectable.
- Require TLS 1.2 or newer for HTTPS checks. Official requests try TLS 1.3 first and log a recommendation if they use TLS 1.2 after a handshake compatibility failure.
- Use the official endpoint for optional exit IPv4 verification by default. Report lookup timeouts separately from address mismatches.
- Use the selected HTTPS mode during startup and recovery. Authorized API clients can request an on-demand diagnostic refresh.
- Let the local API refresh the standard heartbeat or the detailed endpoint. Add a one-shot LuCI diagnostic and return the original `X-PGHB-*` response headers.
- Place the configuration and diagnostic tools on one row, show results in LuCI dialogs and keep live API status in the main status panel.
- Add status, timed block requests and withdrawal of the caller's own requests to the optional LAN API.
- Correct firewall status when a kernel permit has expired while the firewall lock is busy.
- Display failed-check progress and overlapping blocking reasons from the active policy.
- Distinguish missing, malformed and IPv6-only responses during IPv4 verification.
- Preserve active firewall permits and timed API blocks when changing diagnostic settings.
- Test the current LuCI draft through local SOCKS, with results kept separate from live enforcement.
- Group connection settings by check method and exit IPv4 verification. Move setup and troubleshooting tools below the settings.
- Show active timed block requests in the local API tab and group detailed diagnostic settings under Advanced diagnostics.
- Validate whole-second API and diagnostic settings in LuCI, including the relationship between the default and maximum block duration.
- Clear event logs, recent check details and recovery history together. An older refresh can no longer restore cleared entries on screen.
