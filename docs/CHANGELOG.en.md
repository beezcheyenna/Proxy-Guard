# Changelog

[English](CHANGELOG.md) · [简体中文](CHANGELOG.zh-CN.md) · [日本語](CHANGELOG.ja.md) · [Русский](CHANGELOG.ru.md) · [فارسی](CHANGELOG.fa.md)

[Home](../README.md) · [User guide](USER-GUIDE.md)

<a id="210"></a>
<a id="202"></a>
<a id="r23"></a>

## 2.1.0 (changes since 2.0.1)

### r8

#### PassWall and recovery

- Fixed a problem that could leave devices offline after a PassWall restart or policy change. Proxy Guard now recognizes both [Reload Leak Protection](COMPATIBILITY.md#passwall-reload) and older forwarding rules.
- When the firewall reloads, traffic that needs PassWall or PassWall2 stays blocked until the active rules and proxy connection pass verification. Proxy Guard can send the next PGHB heartbeat as soon as the rules are ready to restore access sooner.

#### Process and TUN monitoring

- With **Monitor proxy client services** enabled in protection mode, the [selected trigger](USER-GUIDE.md#process-exits) now responds sooner to a core exit, even during a firewall check. Concurrent firewall updates by other programs can still delay blocking.
- Even when the proxy core stays up, both trigger settings block Internet access if the client’s supervisor exits. **Any service** also blocks access if a monitored TUN interface goes down or disappears.
- Service monitoring stays active when an access permit renews. A failure detected during renewal still triggers protection.
- Proxy Guard keeps monitoring a running PassWall core when an update replaces its executable on disk.

#### Client checks and local API

- Proxy Guard verifies the running executable and process owner. On older PassWall setups, an unrelated DNS listener can no longer make the service appear ready.
- Authenticated SOCKS checks verify the local connection before sending credentials.
- OpenClash automatic detection stops if the active configuration exceeds 8 MiB or listener data is malformed. [Detection requirements](COMPATIBILITY.md#client-identity)
- [`GET /status`](API.md#api-access) now checks the source too. Use HTTPS and the API UUID from router loopback or a client the router can reach directly through the `lan` firewall zone.

#### Connection checks

- Updated the bundled OpenSSL library to 4.1.1.
- Official PGHB checks still require TLS 1.3. The client now uses OpenSSL’s default key exchange groups and no longer requires `X25519MLKEM768`.
- Official and third-party HTTPS checks and exit IP lookups prefer ECH and HTTP/2. ECH lookups and retries share the original timeout.
- [Detailed PGHB diagnostics](PGHB.md#pghb-kex) now include `X-PGHB-KEX` when available. It shows the key exchange group negotiated with Cloudflare.
- Fixed a case where a late UDP reply could hide a SOCKS5 refusal or an incomplete reply on the control connection.

#### LuCI

- The overview, setup wizard and event log fit narrow screens better in Argon and Bootstrap. Long labels and buttons wrap without obscuring controls.
- In the setup wizard, add or remove individual addresses, networks and ports, or paste several at once.
- **Review settings** now shows whether the local control API will be enabled after you apply the settings.
- LuCI shows a message as soon as you start restoring the previous settings. The copy button is disabled when the API UUID is empty.

#### Installation and upgrades

- Fixed a misleading `Not found` message when an upgrade, forced reinstall or uninstall tried to remove an already unregistered service.

## 2.0.1

### r2

- Official PGHB heartbeats, exit IPv4 checks that use PGHB, and detailed diagnostics now require TLS 1.3 with `X25519MLKEM768`. There is no fallback. [Check your settings after upgrading](USAGE.md#upgrade).
- Third-party HTTPS checks and exit IP lookups still support TLS 1.2 or later. The new requirement does not affect forwarded traffic or connections to the router’s API.
- The LuCI overview shows whether Internet access is blocked and what must happen before access resumes. Retrying exit IPv4 verification no longer displays a first-check message.
- The setup wizard explains when settings take effect or roll back. It no longer reports a schedule as saved before you apply it.
- The proxy test dialog distinguishes unsaved settings from active ones. If you enter `hb.pghb.app/f` as a routine check target in raw UCI, the error points to the official diagnostics on the overview page.
- LuCI warns about sensitive values in UCI downloads and asks for confirmation before replacing the API UUID or clearing logs and recovery history.
- API diagnostic options fit narrow screens, checkboxes have accessible names, and time ranges in Persian logs match the order shown on the overview.

### r1

- HTTPS checks now use the bundled libcurl 8.23.0 and OpenSSL 3.5.10, so they no longer depend on the versions installed by the firmware.
- The router still needs `ca-bundle` to verify certificates. Update Proxy Guard to receive fixes for the bundled libraries.

## 2.0.0

### r10

- Toolbar buttons wrap on smaller screens so the last action stays visible.

### r9

- Keyboard navigation skips hidden settings, preventing accidental changes to the connection check method.

### r8

#### Upgrading from 1.0.2

- A native C core now handles network checks, service monitoring and firewall permits. The universal package has been retired. [Choose an IPK or APK](USAGE.md#choose-package) that matches your firmware’s exact package architecture.
- Available architectures include `x86_64` · `aarch64_generic` · `aarch64_cortex-a53` · `aarch64_cortex-a72` · `aarch64_cortex-a76`.
- Back up your configuration and confirm or roll back any pending changes before upgrading. After installation, review the protected devices and IPv6 scope in LuCI.

#### Protection and recovery

- During startup and firewall reloads, Proxy Guard rechecks forwarded traffic after destination NAT. Reloading rules no longer briefly empties the address sets that define which devices are protected.
- Proxy Guard batches repeated nftables updates from PassWall and PassWall2. When either client restarts or switches nodes, Proxy Guard checks the current forwarding rules before restoring access. For Nikki, Proxy Guard also verifies forwarding on each protected ingress interface.
- If a gap in the client log hides the startup completion message, recovery can continue once Proxy Guard verifies the required services, the process listening on the SOCKS port and the forwarding rules.
- When a scheduled block ends, Proxy Guard keeps a valid permit from the pre-check to avoid a second interruption. Changing unrelated probe settings preserves timed blocks set through the LAN API.
- On supported routers in protection mode, [the suspend command](USER-GUIDE.md#guarded-suspend) revokes access before sleep. If that fails, the command cancels suspend. After wake-up, the proxy must pass a fresh check before access resumes.

#### Proxy checks

- HTTPS checks use libcurl directly, avoiding a separate curl process for each request. Regular third-party checks can query two targets at once. LuCI warns that frequent requests may cause sites to rate-limit or block the proxy exit IP.
- If a SOCKS5 UDP probe gets no reply, Proxy Guard can retry once within the original timeout. A valid late reply to the first request still counts.
- For OpenClash and Nikki, Proxy Guard can read authentication settings from the selected SOCKS or mixed listener.

#### LuCI and diagnostics

- Setup retries a failed initial status request. Confirming or rolling back settings refreshes the status without discarding unsaved edits. Changing the ingress device prompts you to review the IPv6 scope again.
- If the configuration service restarts while applying a change, it can pick up the pending request.
- Port fields require decimal integers. Invalid numbers in disabled options no longer prevent you from saving other settings.
- Diagnostic reports include the package revision and distinguish skipped UDP checks from failures. The event log keeps recent entries in the order they occurred, even after a clock correction.

## 1.0.2

### r1

- On supported nftables configurations, fix a brief window where traffic that requires the proxy could go direct while PassWall or PassWall2 switches nodes. Protected Internet access resumes after Proxy Guard verifies the new forwarding rules and proxy connection.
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
