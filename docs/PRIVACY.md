# Privacy and network activity

[English](PRIVACY.md) · [简体中文](PRIVACY.zh-CN.md) · [日本語](PRIVACY.ja.md) · [Русский](PRIVACY.ru.md) · [فارسی](PRIVACY.fa.md)

## Requests made by the plugin

**By default**, monitoring sends HTTPS checks through the local proxy to `hb.pghb.app`. To use your own target, select third-party HTTPS in the connection check settings and edit the targets. If you enable exit IPv4 verification, choose its source separately. On-demand diagnostics can still contact PGHB.

| Destination | When contacted |
| --- | --- |
| `https://hb.pghb.app/` | Default endpoint for connectivity checks, optional exit IPv4 verification and API diagnostics (**Standard heartbeat**). |
| `https://hb.pghb.app/f` | LuCI uses this address for **Run official HTTPS diagnostics**, even with third-party checks. The API uses it only when **Detailed diagnostics** is selected. |
| `https://www.gstatic.com/generate_204` · `https://connectivity-check.ubuntu.com/` | Default targets if you select third-party HTTPS. You can replace them. |
| `https://api.ipify.org/` · `https://4.ident.me/` | Default pair for third-party exit IPv4 lookup. The second is used only if the first times out. |
| <a id="ech"></a>`https://cloudflare-dns.com/dns-query` | To obtain ECH settings, Proxy Guard may query the destination’s HTTPS record through the same SOCKS proxy. Cloudflare DNS sees the proxy exit IP and the queried domain, including custom sites and any backup IP service used. |

The destination can see the proxy’s exit address, request time and path.

[Third-party HTTPS targets](USER-GUIDE.md#https-targets) · [Diagnostic fields](PGHB.md#pghb-connection) · [Local API](API.md)

Optional UDP DNS checks run only when their switches and prerequisites allow them. A DNS check discloses the configured query name to its destination. Intervals, waiting periods, enhanced monitoring and request duration affect request frequency. No third-party service is guaranteed to remain available or free from rate limits.

Process, socket, interface and client-log monitoring reads local information. The plugin does not send these readings to the project maintainer.

## Stored information

The plugin stores its UCI settings, confirmation/rollback state, runtime status, events and check logs. Runtime logs normally reside in RAM and are lost on reboot. Separately configured persistent or remote system logging may retain or forward them.

To delete plugin events, check details and recovery history, select **Clear logs and recovery history** and confirm. This action is permanent. It leaves protection and copies in system logs unchanged.

Proxy Guard keeps the API UUID in memory. Disabling the API and applying the change invalidates the UUID immediately. Rolling back the settings cannot restore it. Re-enabling the API or restarting the router with the API enabled generates a new UUID. Authenticated API responses and event logs visible to plugin administrators include the UUID. External heartbeat diagnostics use a separate random value (nonce) when needed.

## Sharing reports and screenshots

To report a problem, open **Configuration and diagnostics** and select **View sanitized diagnostic report**. Use **Download report** to save a copy. Generating the report runs no Internet tests and uploads nothing. Review the file before sharing.

Share redacted evidence when reporting ordinary issues. Keep unpatched vulnerability details out of public reports.

Hide the API UUID in screenshots, responses and logs. If you have shared it, select **Replace UUID** in LuCI and confirm. The old UUID stops working immediately. Update every app that uses it.

Check IP addresses, domains, account names, device IDs, tokens, SOCKS authentication, panel and subscription URLs, query parameters, Cookies, Authorization headers, HAR files and private keys before sharing. Documentation can use `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32` as example networks.

## Protecting configuration and keys

Keep configurations, private keys and log backups in restricted storage. Use your own credentials and addresses when setting up a device. If you expose a credential, revoke or rotate it before removing the published copy.

Under **Raw UCI configuration**, **Download editor contents** saves the current text, including unsaved edits and any secrets you typed. Leave placeholders unchanged to keep saved credentials. The downloaded file retains those placeholders, so it cannot restore the credentials they hide.
