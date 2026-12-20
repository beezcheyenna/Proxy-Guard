# Privacy and network activity

[English](PRIVACY.md) · [简体中文](PRIVACY.zh-CN.md) · [日本語](PRIVACY.ja.md) · [Русский](PRIVACY.ru.md) · [فارسی](PRIVACY.fa.md)

## Requests made by the plugin

**By default**, monitoring sends HTTPS checks through the local proxy to `hb.pghb.app`. To use your own target, select third-party HTTPS in the connection check settings and edit the targets. If you enable exit IPv4 verification, choose its source separately. On-demand diagnostics can still contact PGHB.

| Destination | When contacted |
| --- | --- |
| `https://hb.pghb.app/` | Default HTTPS check when monitoring is active. Also the default source for optional exit IPv4 verification. |
| `https://hb.pghb.app/f` | Detailed diagnostics in LuCI or an authorized API diagnostic when this endpoint is selected. |
| `https://www.gstatic.com/generate_204` · `https://connectivity-check.ubuntu.com/` | Default targets if you select third-party HTTPS. You can replace them. |
| `https://api.ipify.org/` · `https://4.ident.me/` | Default pair for third-party exit IPv4 lookup. The second is used only if the first times out. |

The destination can see the proxy’s exit address, request time and path.

[Third-party HTTPS targets](USER-GUIDE.md#https-targets) · [Diagnostic fields](PGHB.md#pghb-connection) · [Local API](API.md)

Optional UDP DNS checks run only when their switches and prerequisites allow them. A DNS check discloses the configured query name to its destination. Intervals, waiting periods, enhanced monitoring and request duration affect request frequency. No third-party service is guaranteed to remain available or free from rate limits.

Process, socket, interface and client-log monitoring reads local information. The plugin does not send these readings to the project maintainer.

## Stored information

The plugin stores its UCI settings, confirmation/rollback state, runtime status, events and check logs. Runtime logs normally reside in RAM and are lost on reboot; separately configured persistent or remote system logging may retain or forward them.

The API UUID is stored in runtime memory. Use **Replace UUID** in LuCI to renew it immediately. Rebooting with the API enabled also generates a new UUID. The UUID is included in authenticated API responses and in event logs visible to plugin administrators. The heartbeat request to the external service carries its own diagnostic nonce when applicable.

## Sharing reports and screenshots

For issue reports, start with **Configuration and diagnostics** → **View sanitized diagnostic report**. Review the file before sharing. Proxy Guard does not upload it.

Share redacted evidence when reporting ordinary issues. Keep unpatched vulnerability details out of public reports.

Hide the API UUID in screenshots, responses and logs. If you have shared it, select **Replace UUID** in LuCI and update your API clients.

Check IP addresses, domains, account names, device IDs, tokens, SOCKS authentication, panel and subscription URLs, query parameters, Cookies, Authorization headers, HAR files and private keys before sharing. Documentation can use `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32` as example networks.

## Protecting configuration and keys

Keep configurations, private keys and log backups in restricted storage. Use your own credentials and addresses when setting up a device. If you expose a credential, revoke or rotate it before removing the published copy.

Placeholders in the raw UCI editor preserve existing secrets. A copy containing only placeholders cannot restore lost credentials.
