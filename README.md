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

## Upstream vs Proxy-Guard-Enhanced

| Capability | Main Proxy Guard 1.0.2 | Proxy-Guard-Enhanced | What changes for you |
|---|---|---|---|
| Maximum recovery hold | No configurable limit | Opt-in `fast_hold_enabled` + `fast_hold_seconds` (default 300s, range 10-86400s) | A stuck recovery releases traffic at the limit until a fresh probe succeeds |
| Direct traffic during a PassWall outage | Blocked with all protected traffic | Opt-in `passwall_direct_hold` with leased `direct_hold_ifaces` | Direct destinations keep working for leased LAN interfaces; proxied and unclassified traffic stay blocked |
| PassWall stop and restart | Scope token change flushes the split | Separate `pw-native-change` and `pw-scope-change` tokens | The verified split survives unchanged-config PassWall restarts and still fails closed on Guard scope or config edits |
| Upgrade and policy compatibility | Hold-open policy is outside the installed schema | Policy schema 4 and PassWall path schema 2, upgrade-safe fingerprint, proxy-only local jump proof | Upgrades install the full hold policy once and keep verification strict |
| Leased interface safety | Not available | `direct_hold_ifaces` in `proxy_guard` and `proxy_guard_path`, renewed on a 6s lease | The direct path expires automatically if the guard stops renewing it |
| UI and translations | No direct-hold control | LuCI checkbox, config schema, defaults, and en/fa/ja/ru/zh-cn strings | Enable or disable the feature from the Proxy Guard overview |
| Build reliability | Uses checkout line endings | `tools/build_ipk.py` normalizes text payloads to LF; `tools/build_local.py` builds from precompiled catalogs | Text payloads stay LF, so the firewall include does not fail from CRLF line endings |
| Tests | Upstream test suite | Added bounded-hold, direct-hold, scope-preservation, and watcher-ownership tests | See [docs/OUR_CHANGES.md](docs/OUR_CHANGES.md) for the complete test list and router results |

## Quick start

1. Follow the upstream [installation guide](docs/USAGE.en.md) for IPK or APK setup.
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
