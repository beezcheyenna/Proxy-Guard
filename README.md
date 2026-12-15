# Proxy-Guard-Enhanced

**A LuCI proxy kill switch for OpenWrt and iStoreOS that stays fail-closed, with bounded holds and a direct-only path through PassWall outages.**

Proxy-Guard-Enhanced is our fork of [Proxy Guard](https://github.com/beezcheyenna/Proxy-Guard). It keeps the upstream protection model and adds three practical additions for real-world outages: a maximum hold time, a way to keep direct sessions alive while PassWall is down, and split-policy retention across PassWall restarts.

## The problem it solves

Proxy Guard blocks internet traffic for selected devices when PassWall or PassWall2 fails. That stops accidental direct leaks. It also creates two practical problems during an outage:

- A recovery that never finishes can leave protected devices blocked indefinitely.
- Stopping PassWall for maintenance or a node change blocks direct connections such as remote desktop or SSH, even when those destinations never needed the proxy.

Proxy-Guard-Enhanced adds bounded holds and a leased direct-only path for those cases. Proxy and unclassified traffic stay blocked, configuration edits still fail closed, and both new hold options are off by default.

## Why Proxy-Guard-Enhanced?

- **Keep direct sessions alive during a PassWall outage.** The opt-in `passwall_direct_hold` leases protected LAN interfaces and lets the last verified split pass only destinations classified as direct.
- **Cap how long protection can block.** The opt-in `fast_hold_enabled` and `fast_hold_seconds` settings release the safety valve at the configured limit until a fresh proxy probe passes.
- **Survive a PassWall stop and restart.** Native PassWall table churn triggers a fresh audit without wiping the verified split, while Guard scope changes and PassWall config edits still flush it.
- **Stay fail-closed by default.** Direct hold and bounded hold are opt-in. Proxied and unclassified traffic remain blocked during a hold.
- **Upgrade cleanly.** Policy schema 4 and PassWall path schema 2 protect the new chains and sets during package upgrades, and the proof checks accept proxy-only local PassWall jumps.
- **Build safe IPKs.** Text package files are normalized to LF so an OpenWrt `fw4` include cannot fail from CRLF line endings.

## Feature difference: upstream vs Proxy-Guard-Enhanced

Every feature in this table exists only in Proxy-Guard-Enhanced. The main Proxy Guard 1.0.2 release does not include any of them.

| Feature | Main Proxy Guard 1.0.2 | Proxy-Guard-Enhanced | What it does |
|---|---|---|---|
| Bounded recovery hold (`fast_hold_enabled`) | ❌ No | ✅ Yes | Caps how long a failed proxy can block protected devices. At the limit, traffic is released until a fresh probe succeeds. |
| Configurable hold limit (`fast_hold_seconds`) | ❌ No | ✅ Yes (default 300s, range 10-86400s) | Sets the maximum hold duration used by the bounded recovery hold. |
| Direct-only outage hold (`passwall_direct_hold`) | ❌ No | ✅ Yes (opt-in) | Keeps destinations classified as direct reachable during a PassWall outage while proxied and unclassified traffic stay blocked. |
| Leased interface safety (`direct_hold_ifaces`) | ❌ No | ✅ Yes | Renews a 6-second lease while the guard runs; the direct path expires automatically if the guard stops renewing it. |
| Verified split preservation across PassWall stop/restart | ❌ No (flushes split) | ✅ Yes | Keeps the verified split across native PassWall table churn when PassWall configuration and Guard scope are unchanged. |
| Separate native and Guard scope tokens | ❌ No (single scope token) | ✅ Yes (`pw-native-change` + `pw-scope-change`) | PassWall restarts preserve the split; Guard scope and PassWall config edits still fail closed. |
| Upgrade-safe hold policy | ❌ No | ✅ Yes (policy schema 4, path schema 2) | Installs the full hold policy once on upgrade and keeps hold-open elements out of the policy fingerprint. |
| Proxy-only local PassWall jump support | ❌ No | ✅ Yes | Proof and verdict checks accept proxy-only local PassWall jumps. |
| LuCI control, config schema, defaults, and translations | ❌ No | ✅ Yes (en/fa/ja/ru/zh-cn) | Enables and documents the direct-hold option in the Proxy Guard overview. |
| LF-normalized IPK text payloads | ❌ No (uses checkout line endings) | ✅ Yes | Prevents CRLF line endings from breaking the `fw4` include on OpenWrt. |
| Local build helper (`tools/build_local.py`) | ❌ No | ✅ Yes | Builds an IPK from the precompiled translation catalogs. |
| Added hold, scope, and watcher tests | ❌ No (upstream suite only) | ✅ Yes | Covers bounded hold, direct hold, split preservation, and watcher ownership. |

See [docs/OUR_CHANGES.md](docs/OUR_CHANGES.md) for the complete test list and router verification results.

## Quick start

1. Download the latest IPK from [GitHub Releases](https://github.com/xenstar/Proxy-Guard-Enhanced/releases) or follow the [installation guide](docs/USAGE.en.md).
2. Open **Services > Proxy Guard** in LuCI and finish the wizard.
3. Enable the features you need:
   - `fast_hold_enabled` and `fast_hold_seconds` to cap a long hold.
   - `passwall_direct_hold` to allow direct destinations while PassWall is unavailable.
4. Save and Apply, then verify one client's traffic path before relying on the hold.

Build the IPK from this repository:

```bash
python tools/build_local.py
```

The package is written to `dist/luci-app-proxy-guard_1.0.2-3_all.ipk`.

## Verified on the router

| Check | Result |
|---|---|
| Unit suites | core 230, fast-config, inventory 30, hold 15, proof 47, verdict 48, PassWall2 verdict 53, fast-state 398, reconcile 83, watcher ownership 32 |
| Hold while PassWall stopped | `split4` kept 10 rules; decision reported `closed=true, preserved=true` |
| Direct traffic from PC during hold | `https://223.5.5.5` returned 404 in 0.19s |
| Proxied traffic from PC during hold | `https://www.google.com` timed out after 3s |
| Recovery | PassWall returned with 4 xray processes; Guard reached `healthy`; final direct 404 and proxied 200 |

## Who is this for?

- OpenWrt and iStoreOS users running PassWall or PassWall2 who need remote desktop or SSH access to survive a proxy outage.
- Users who want a hard ceiling on how long protection can block the network.
- Operators who want the upstream kill-switch model with explicit, testable hold behavior.

## Limits

- Direct hold and bounded hold are off by default. Turn them on only after verifying your client scope.
- Only traffic that crosses the router is protected.
- DNS can be unavailable during a PassWall outage because the proxy and DNS services are stopped. Test with literal IPs or cached DNS.
- Editing PassWall configuration or Proxy Guard scope during an outage flushes the preserved split and fails closed.
- Upstream protection, setup and recovery guides still apply.

## Documentation

- [Complete fork change list and verification](docs/OUR_CHANGES.md)
- [User guide](docs/USER-GUIDE.en.md)
- [Installation and removal](docs/USAGE.en.md)
- [Troubleshooting and recovery](docs/RECOVERY.en.md)
- [Build from source](docs/BUILDING.en.md)
- [Privacy](docs/PRIVACY.en.md)
- [Upstream Proxy Guard](https://github.com/beezcheyenna/Proxy-Guard)

[MIT License](LICENSE) | [Third-party notices](docs/THIRD_PARTY_NOTICES.md) | [Disclaimer](docs/DISCLAIMER.en.md) | [Contributing](CONTRIBUTING.md)
