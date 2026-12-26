# Compatibility and limits

[English](COMPATIBILITY.md) · [简体中文](COMPATIBILITY.zh-CN.md) · [日本語](COMPATIBILITY.ja.md) · [Русский](COMPATIBILITY.ru.md) · [فارسی](COMPATIBILITY.fa.md)

Use firewall4 and nftables with LuCI. OpenWrt 24 uses IPK and OpenWrt 25.12 uses APK. For iStoreOS and ImmortalWrt, match the firmware’s package manager and kernel dependencies.

[Which package do I need?](USAGE.md#choose-package)

<a id="requirements"></a>

## Protection mode prerequisites

Proxy Guard cannot confirm protection in the following cases.

- Software or hardware flow offloading is enabled in UCI, or an nft flowtable is still active.
- `bridge-nf-call-iptables` or `bridge-nf-call-ip6tables` sends switched traffic through the IP firewall.
- Proxy Guard cannot verify the ingress device, kernel capabilities, bridge state or installed firewall policy.

<a id="clients"></a>

## Check your proxy client

If several clients are installed, select the one that handles this device’s traffic in the setup wizard. Check that **SOCKS5 port for checks** matches the port the client listens on. To use a different port, turn off **Detect proxy and DNS ports automatically** and check the proxy and DNS port lists as well.

[Port settings](USER-GUIDE.md#ports) · [Compatibility test matrix](TEST-MATRIX.md)

| Proxy client | Forwarding modes | What to check |
| --- | --- | --- |
| PassWall | TCP REDIRECT with UDP TPROXY, or TCP/UDP TPROXY | Check the local SOCKS listener for the active node in PassWall. Use the port on the router. The remote server has a separate port. Enable the client's IPv6 TPROXY support if you need IPv6 to go through the proxy. Check routed IPv6 traffic separately. |
| PassWall2 | TCP/UDP TPROXY | After switching nodes, recheck the active SOCKS listener and the TCP and UDP forwarding rules. Verify any other forwarding mode on your setup. |
| OpenClash | REDIRECT with TPROXY, or TUN | Keep SOCKS authentication enabled if configured. If authentication fails, recheck the selected client and detected port before retrying. Enable IPv6 UDP proxying in the client if you need UDP over IPv6. |
| Nikki | REDIRECT + TPROXY or TUN | Keep SOCKS authentication. In TUN mode, verify the actual LAN ingress for IPv4 and IPv6. |
| HomeProxy | REDIRECT with TPROXY, or system TUN | Check the running sing-box mode. If you need IPv6 UDP, test it separately from TCP on this firmware. |

<a id="passwall--passwall2"></a>

### Node switching in PassWall and PassWall2

Check **Enable Proxy Guard** and select **Protect Internet access**. In **Failure protection and recovery**, enable **Monitor proxy client services** and verify the detected client or select it manually. Log monitoring is optional.

On supported nftables configurations, Proxy Guard blocks traffic that requires the proxy during a node switch until it verifies both the new forwarding rules and proxy connectivity.

If a proxy failure is confirmed during the switch, the general block also covers connections that normally go direct. The same applies while a scheduled or API block is active.

<a id="routes"></a>

<a id="does-traffic-cross-this-router"></a>

## Traffic paths and secondary gateways

Protection covers only traffic passing through this router. Check both directions and both IP families, especially with VPNs, multiple bridges or hardware acceleration.

**Secondary gateway on the same subnet, without NAT.** The laptop sends requests through the secondary gateway. The main router may send replies straight to the laptop, as shown by the dotted arrow. Proxy Guard cannot filter those replies.

```mermaid
flowchart LR
    A["Laptop"] --> B["Secondary gateway · Proxy Guard"] --> C["Main router"] <--> D["Internet"]
    C -.-> A
```

## UDP and IPv6

A proxy core can affect results even when the client is detected correctly. NaiveProxy does not relay UDP. Native IPv4-only listeners do not establish IPv6 proxying.

Test IPv6 UDP separately. TCP and SOCKS handshakes do not verify this path.

## Interface languages

The LuCI application is available in English, Simplified Chinese, Japanese, Russian and Persian. [Client log support](LOG_COMPATIBILITY.md)

[Check that protection works](GUIDED-SETUP.md#verify) · [Troubleshooting and recovery](RECOVERY.md)
