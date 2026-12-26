# 兼容范围与限制

[English](COMPATIBILITY.md) · [简体中文](COMPATIBILITY.zh-CN.md) · [日本語](COMPATIBILITY.ja.md) · [Русский](COMPATIBILITY.ru.md) · [فارسی](COMPATIBILITY.fa.md)

使用 LuCI、firewall4 和 nftables。OpenWrt 24 使用 IPK，OpenWrt 25.12 使用 APK。iStoreOS 和 ImmortalWrt 按各自固件的包管理器及内核依赖选择。

[我该下载哪个安装包？](USAGE.zh-CN.md#choose-package)

<a id="requirements"></a>

## 保护模式的环境条件

以下情况会阻止确认保护配置。

- UCI 开启了软件或硬件流量卸载，或仍有生效的 nft flowtable。
- `bridge-nf-call-iptables` 或 `bridge-nf-call-ip6tables` 将纯交换流量送入 IP 防火墙。
- 无法核验入口设备、内核能力、桥接状态或已安装的防火墙策略。

<a id="clients"></a>

## 按代理客户端检查设置

安装了多个客户端时，在设置引导里选择实际处理这台设备流量的客户端。核对「代理检测使用的 SOCKS5 端口」与客户端的监听端口是否一致。如果要手动指定端口，请关闭「自动识别代理和 DNS 端口」，同时核对代理端口和 DNS 端口列表。

[端口设置](USER-GUIDE.zh-CN.md#ports) · [兼容性测试矩阵](TEST-MATRIX.zh-CN.md)

| 代理客户端 | 转发方式 | 配置要点 |
| --- | --- | --- |
| PassWall | TCP REDIRECT + UDP TPROXY，或 TCP/UDP TPROXY | 查看当前节点对应的本机 SOCKS 监听端口，别误填远端节点端口。需要代理 IPv6 时，在客户端开启 IPv6 TPROXY。经路由转发的 IPv6 流量单独核验。 |
| PassWall2 | TCP/UDP TPROXY | 切换节点后，复核当前 SOCKS 监听端口和 TCP、UDP 转发规则。其他转发方式按设备配置验证。 |
| OpenClash | REDIRECT + TPROXY，或 TUN | 已配置 SOCKS 认证时请保留认证。若提示认证失败，先核对所选客户端和识别到的端口，再重新测试。需要代理 IPv6 UDP 时，在客户端启用对应选项。 |
| Nikki | REDIRECT + TPROXY 或 TUN | 保留 SOCKS 认证。TUN 模式下，核对 IPv4 和 IPv6 的实际 LAN 入口。 |
| HomeProxy | REDIRECT + TPROXY，或 system TUN | 核对正在运行的 sing-box 转发模式。需要 IPv6 UDP 时，请在当前固件上单独测试这条通路，TCP 测试无法代替它。 |

<a id="passwall--passwall2"></a>

### PassWall 与 PassWall2 的节点切换保护

勾选「启用 Proxy Guard」，将「工作模式」设为「保护模式」。在「**故障保护与恢复**」开启「**监视代理客户端服务**」，核对自动识别结果或手动选择客户端。日志监视可选。

在支持的 nftables 配置下，切换节点时，插件会阻断应走代理的流量，待新转发规则和代理连通性都通过核验后再放行。

如果切换期间确认代理故障，原本按规则直连的外网流量也会被阻断。定时断网或 API 限时断网生效时同样如此。

<a id="routes"></a>

<a id="流量经过这台路由器吗"></a>

## 流量路径与旁路由

仅保护经过本机的流量。使用 VPN、多网桥或硬件加速时，分别核对 IPv4 和 IPv6 的双向路径。

**同网段、无 NAT 的旁路由部署。** 电脑通过旁路由发出请求，主路由却可能沿虚线直接把回复交给电脑。旁路由上的 Proxy Guard 无法拦截这部分回程流量。

```mermaid
flowchart LR
    A["电脑"] --> B["旁路由 · Proxy Guard"] --> C["主路由"] <--> D["互联网"]
    C -.-> A
```

## UDP 与 IPv6

代理内核会影响检测和转发结果。NaiveProxy 不提供 UDP 中继。仅监听 IPv4 的服务无法证明 IPv6 已走代理。

IPv6 UDP 需单独验证，TCP 连接或 SOCKS 握手成功不能证明该通路可用。

## 界面语言

LuCI 插件支持英语、简体中文、日语、俄语和波斯语。[客户端日志适配](LOG_COMPATIBILITY.zh-CN.md)

[检查保护是否生效](GUIDED-SETUP.zh-CN.md#verify) · [故障排查与恢复](RECOVERY.zh-CN.md)
