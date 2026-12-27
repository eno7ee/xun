# Linux 透明网关部署路径

部署一台透明网关：局域网客户端无需任何配置，流量经策略路由被 TPROXY/REDIRECT 劫持进 XUN，按路由出站。规则全部装在网关自身，文档提供与安装一一对应的清理清单。

## 1. 前提、权限与支持组合

- Linux 网关（两个接口面：LAN 侧收客户端流量、WAN 侧出网）；内核需支持 TPROXY（标准发行版满足）。
- **权限**：root，或专用用户 + `CAP_NET_ADMIN`（`IP_TRANSPARENT`/TPROXY socket 与规则装载都需要；systemd unit 变体见 `configs/systemd/xun.service` 注释行）。
- **支持组合**：TPROXY 的 v4/v6 各覆盖 TCP 与 UDP；REDIRECT 仅 TCP（nat-REDIRECT 不保留 UDP 原目的地，XUN 配置编译期拒绝 `redirect` + udp）。eBPF 转向未实现；Windows 非 Linux 不适用。
- 参数约定（下文命令统一替换）：`LAN_IF`（客户端侧接口，如 `eth1`）、`TPROXY` 端口 12345（v4）/12346（v6）、`REDIRECT` 端口 12347。

## 2. XUN 配置

以 `configs/gateway/tproxy-minimal.json` 为底稿：

- 三个 dokodemo-door 入站：v4 TPROXY（`0.0.0.0:12345`，tcp+udp）、v6 TPROXY（`[::]:12346`，tcp+udp）、v4 REDIRECT（`0.0.0.0:12347`，仅 tcp）。`followRedirect` + `tproxy` 键在 settings 内（XUN 旋钮位置与 core 的 `sockopt.tproxy` 不同）。
- 裸 IPv6 listen 必须方括号形式（`"[::]"`）。
- `sniffing` 开启且 `destOverride: ["http","tls","quic"]`：透明流量的域名恢复只靠嗅探（SNI/Host/QUIC ClientHello），域名路由与日志可读性都依赖它。
- 出站默认 `direct`（freedom）。**freedom 默认私网黑洞（final rule）是防环生产默认，不要放行**：网关误把回程流量再代理一次时，私网黑洞会阻断环路。仅隔离实验环境（如 `scripts/tproxy-steering.sh` 的 198.18.0.0/15 benchmark 网段）才需要 `finalRules` 显式放行测试网段。
- 校验：`xun -c tproxy-minimal.json validate`（透明配置在非 Linux 校验即拒绝；redirect+udp 编译期拒绝）；`xun -c tproxy-minimal.json doctor` 汇总环境、权限、依赖与无效配置项。

## 3. 流量转向规则（TPROXY 为主）

规则只装 PREROUTING 链，并全部限定入接口（nft 写 `iifname "LAN_IF"`，iptables 写 `-i LAN_IF`）。**不要在 OUTPUT 链装劫持规则**，否则 XUN 自身发出的流量会被再次劫持形成自环（豁免原理见 §5）。

### 3.1 nftables（推荐）

```text
# /etc/nftables.d/xrs-tproxy.nft —— 参数化自 scripts/tproxy-steering.sh（六臂验证设计）
table ip xrs-tproxy {
    chain steer {
        type filter hook prerouting priority mangle; policy accept;
        iifname "LAN_IF" meta l4proto tcp tcp dport 80 tproxy ip to :12345 meta mark set 1 accept
        iifname "LAN_IF" meta l4proto udp udp dport 80 tproxy ip to :12345 meta mark set 1 accept
        # REDIRECT 变体（仅 TCP）：取消注释启用，nat 表动作在 mangle 链内同规则形态
        # iifname "LAN_IF" meta l4proto tcp tcp dport 8080 redirect to :12347 accept
    }
}
table ip6 xrs-tproxy6 {
    chain steer {
        type filter hook prerouting priority mangle; policy accept;
        iifname "LAN_IF" meta l4proto tcp tcp dport 80 tproxy ip6 to :12346 meta mark set 1 accept
        iifname "LAN_IF" meta l4proto udp udp dport 80 tproxy ip6 to :12346 meta mark set 1 accept
    }
}
```

按需把 `tcp dport 80` 换成要劫持的端口/端口段（`dport { 80, 443 }`）；劫持全部流量去掉端口匹配。装载：`nft -f /etc/nftables.d/xrs-tproxy.nft`。

### 3.2 iptables 等价翻译

```console
# ip6tables -t mangle -A PREROUTING -i LAN_IF -p tcp --dport 443 -j TPROXY --on-port 12346 --tproxy-mark 1
```

v4 同构（`iptables -t mangle … --on-port 12345`）；REDIRECT 用 nat 表：`iptables -t nat -A PREROUTING -i LAN_IF -p tcp --dport 8080 -j REDIRECT --to-ports 12347`（v6 无 nat REDIRECT）。

### 3.3 策略路由回程（必配，TPROXY 依赖）

fwmark 1 的包要送本机（tproxy socket 在本机）：

```console
# ip rule add fwmark 1 table 100
# ip route add local default dev lo table 100
# ip -6 rule add fwmark 1 table 100
# ip -6 route add local default dev lo table 100
```

## 4. 转发面与 sysctl

```console
# sysctl -w net.ipv4.ip_forward=1
# sysctl -w net.ipv6.conf.all.forwarding=1
# sysctl -w net.ipv4.conf.all.rp_filter=0      # 透明回包（以原目的地身份发出）会被严格 rp_filter 丢弃
# sysctl -w net.ipv4.conf.default.rp_filter=0
```

持久化按发行版惯例写入 `/etc/sysctl.d/`。若网关本就要转发（常规网关形态），仅需补 rp_filter 两行。

## 5. 自身豁免（XUN 无 SO_MARK，豁免靠拓扑）

XUN 不设置 SO_MARK（无对应配置面），豁免由两点保证：

- 转向规则全部限定 `iifname "LAN_IF"`：XUN 自己的出站流量不经 PREROUTING；
- XUN 进程与规则同主机时，其流量走 OUTPUT/转发路径，天然不匹配 `iif`。

多出口/复杂环境需要按 mark 豁免时，只能用 iptables/nft 在 OUTPUT 链对**非 XUN 流量**打 mark 的外部手段（cgroup 或 uid 匹配），本仓不提供 mark 配置面。

## 6. DNS 面

- 默认路径：透明流量目的域名靠 §2 的嗅探恢复，无需 DNS 模块即可做域名路由；目标解析交给 freedom 出站（网关本机解析）。
- 需要 DNS 层能力（劫持 53 端口出站查询、FakeDNS 反查、DoH 上游）时：路由加 `port 53 → dns-out` 规则、出站配 `protocol: "dns"`；FakeDNS 的透明 UDP 回程依赖 §3.3 的策略路由与 FakeUDP 回包 socket（原目的地身份）。
- 客户端若用硬编码 IP（无 SNI/Host），嗅探不可恢复域名，按 IP 规则路由即可，不是故障。

## 7. XUN 侧配置与规则的一致性核对

| 脚手架参数（scripts/tproxy-steering.sh） | 生产替换 |
|---|---|
| `iifname "xrs-c2g-g"` | `iifname "LAN_IF"`（网关 LAN 侧接口） |
| TPROXY 端口 12345（v4）/12346（v6）、REDIRECT 12347 | 与 XUN 配置三入站一致（可改，两处同步） |
| 目的地 198.18.0.10（dest ns） + freedom `finalRules` 放行 | 生产目的地为真实公网，**不配 finalRules**（私网黑洞防环） |
| 脚手架另装 FORWARD 守卫（只放行对照端口，验证拦截用） | **生产不装**，那是验证工具的假阳性防线，不是部署配置 |

## 8. 验证（先隔离后上线）

1. **隔离环境**：用 `scripts/tproxy-steering.sh` 在特权 Linux 主机实跑六臂（TPROXY 的 v4/v6 与 TCP/UDP 组合、REDIRECT、无 steering 对照）：`scripts/tproxy-steering.sh all`；审阅用 `dry-run`。六臂 PASS 表示转向、原目的地恢复、FakeUDP 回程、SO_ORIGINAL_DST 路径全部真实可用。
2. **上线窗口验证**：规则与 XUN 启动后，从一台 LAN 客户端 `curl http://<公网IP或域名>`（应返回真实内容），网关 `journalctl`/日志应见对应 dokodemo 入站记录；再验证**中断恢复**：`systemctl restart xun` 期间客户端请求应失败而非挂死，重启后自愈。
3. **清理验证**：执行 §9 清理清单后，客户端流量应恢复「不被劫持」的原路径（直连或原网关行为），宿主 `nft list ruleset`/`iptables -t mangle -S` 无残留。

## 9. 清理与回滚（与安装一一对应）

```console
# 规则（nft 路径）：整表删除——规则都在本表内，不会误伤宿主其他规则
# nft delete table ip xrs-tproxy
# nft delete table ip6 xrs-tproxy6

# 规则（iptables 路径）：逐条 -D（与 -A 一一对应，替换参数一致）
# iptables  -t mangle -D PREROUTING -i LAN_IF -p tcp --dport 443 -j TPROXY --on-port 12345 --tproxy-mark 1
# iptables  -t mangle -D PREROUTING -i LAN_IF -p udp --dport 443 -j TPROXY --on-port 12345 --tproxy-mark 1
# ip6tables -t mangle -D PREROUTING -i LAN_IF -p tcp --dport 443 -j TPROXY --on-port 12346 --tproxy-mark 1
# ip6tables -t mangle -D PREROUTING -i LAN_IF -p udp --dport 443 -j TPROXY --on-port 12346 --tproxy-mark 1
# iptables  -t nat    -D PREROUTING -i LAN_IF -p tcp --dport 8080 -j REDIRECT --to-ports 12347   # 如配过

# 策略路由
# ip rule del fwmark 1 table 100
# ip route del local default dev lo table 100
# ip -6 rule del fwmark 1 table 100
# ip -6 route del local default dev lo table 100

# sysctl 回退（仅当原主机未开转发时）
# sysctl -w net.ipv4.ip_forward=0 ; sysctl -w net.ipv6.conf.all.forwarding=0
```

宿主零残留的判据：`nft list ruleset` 无 `xrs-tproxy` 表；`ip rule show`/`ip -6 rule show` 无 fwmark 1 条目；`ip route show table 100` 为空。持久化文件（`/etc/nftables.d/`、sysctl.d）同步删除。

## 10. 明确不支持 / 未验证

- 不支持：REDIRECT + UDP（XUN 编译期拒绝）；eBPF 转向；SO_MARK 配置面（§5）。
- 未验证：生产规则的实装与回程路径，上线前先按 §8 在隔离环境验证；`CAP_NET_ADMIN` 专用用户（非 root）运行面；第三方防火墙发行版（firewalld 前端等）的规则持久化格式。
