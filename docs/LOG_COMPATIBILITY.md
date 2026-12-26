# Runtime log compatibility

[English](LOG_COMPATIBILITY.md) · [简体中文](LOG_COMPATIBILITY.zh-CN.md) · [日本語](LOG_COMPATIBILITY.ja.md) · [Русский](LOG_COMPATIBILITY.ru.md) · [فارسی](LOG_COMPATIBILITY.fa.md)

Log monitoring requires client service monitoring. It reads the client’s own log regardless of the LuCI language. Only protection mode can block access in response to log events.

## Triggers and recovery

A restart, stop, failed startup or replacement of forwarding rules can trigger a block. Routine downloads, updates and auxiliary node errors alone do not establish that the main proxy has stopped.

After a restart, check for a completion message from that restart. Access also requires the relevant services to be ready and the proxy to pass fresh checks. A rules-loaded message alone is insufficient.

**If the plugin detects a gap in the log**, it can resume connectivity checks without a completion message after verifying the services, the SOCKS listener and the forwarding rules. The gap itself never releases a block. If access is still blocked, see **Current status** and **What is needed to restore access** on the overview.

[Troubleshooting and recovery](RECOVERY.md) · [Test matrix](TEST-MATRIX.md)

<a id="reviewed-clients-and-messages"></a>

## Supported log formats

| Client | Log format | Recognized messages |
| --- | --- | --- |
| PassWall | `YYYY-MM-DD HH:MM:SS: message` | Fixed Chinese lifecycle messages and retained legacy identifiers. |
| PassWall2 | `YYYY-MM-DD HH:MM:SS: message` | English, Simplified Chinese, Traditional Chinese, Russian and Persian lifecycle messages. |
| OpenClash | `YYYY-MM-DD HH:MM:SS [level] message` | English lifecycle identifiers, with supported dynamic firewall-reload messages. |
| Nikki | `[YYYY-MM-DD HH:MM:SS] [component] message` | English App/Core/Proxy/Profile lifecycle identifiers and delayed-start messages. |
| HomeProxy | `YYYY-MM-DD HH:MM:SS [DAEMON] message` | English lifecycle identifiers and the versioned sing-box startup-completed message. |

If a restart goes undetected, check the log path, timestamp and wording against the table. Forks and translations can change messages. A short interruption between polls can go unnoticed.

<details>
<summary>Timestamp handling and read limits</summary>

Timestamps are interpreted in the router's local time zone. The schedule's fixed UTC offset does not change log timestamp parsing. Delays use monotonic time.

The reader processes at most 64 KiB per round and supports CRLF, partial lines, truncation and rotation. Unknown formats, invalid or future timestamps and missing logs require attention. Polling cannot observe rule deletion before its message is written, and short changes between samples can be missed.

</details>

<details>
<summary>Upstream versions and developer references</summary>

- [PassWall — 5e2bbfa8](https://github.com/Openwrt-Passwall/openwrt-passwall/tree/5e2bbfa8e6a32f7e54a7fe29891a28fb05439e52)
- [PassWall2 — 896c586a](https://github.com/Openwrt-Passwall/openwrt-passwall2/tree/896c586a27c9a7c0b9e3d75b631965dea86b9945)
- [OpenClash — e553e82e](https://github.com/vernesong/OpenClash/tree/e553e82e01c697aefbe1555261a503f425e00ccd)
- [Nikki — 78e1a751](https://github.com/nikkinikki-org/OpenWrt-nikki/tree/78e1a751d55ed0762811f054ee699049473da7b8)
- [HomeProxy — fadaa676](https://github.com/immortalwrt/homeproxy/tree/fadaa676104f59ff6ace480a780a258d846d0aec)

PassWall / PassWall2 `26.11.3-1` · [PassWall 0b969d5a](https://github.com/Openwrt-Passwall/openwrt-passwall/tree/0b969d5a49743a9725c8dc283b01753c5217dd0d) · [PassWall2 176e27cb](https://github.com/Openwrt-Passwall/openwrt-passwall2/tree/176e27cb8d9852ce9b30d2e180810b544d8fc9dc)

HomeProxy log patterns come from revision `fadaa676`. For tested client versions, see [Test matrix](TEST-MATRIX.md).

Upstream log messages retain their original licenses. See [third-party notices](THIRD_PARTY_NOTICES.md).

</details>
