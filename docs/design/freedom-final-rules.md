# freedom FinalRule 设计：默认黑洞私网行为镜像

> 行为对齐目标：xray-core v26.10.17（源码参考树 `xray-core-src/`）

## 1. 背景与决策

xray-core v26.10.17 的 freedom 出站带默认防护：对公网型入站默认 blackhole 私网/环回目标（`getDefaultFinalRule` → `defaultBlockPrivateRule`），连接被读弃、静默挂住 30–90s 后关闭。这是服务端防护策略而非 wire 协议。

rs 镜像该行为：默认开启与上游一致，`finalRules` 配置面一次做全。理由：

1. rs 主场景（公网 REALITY 服务器、面板生态接入）与 core 一致，正是该防护的威胁模型（SSRF：云 metadata 169.254.169.254、内网横移、本机管理面）；
2. 「期望存在但不存在的保护」是最危险的分歧形态：从 core 迁移的用户带着默认已防护的预期；
3. 破坏面与上游同构，生态迁移指引（`finalRules` allow / 路由规则放行）可直接复用；
4. 不触互通硬约束（REALITY/认证数据不受影响）。

## 2. xray-core 语义基线（v26.10.17）

### 2.1 默认规则（按入站协议映射，`getDefaultFinalRule`）

| 入站 | 默认规则 |
|------|----------|
| `vless-reverse` | block-all（一切目标） |
| `vless` / `vmess` / `trojan` / `hysteria` / `wireguard` | block-private |
| `shadowsocks*`（前缀） | block-private |
| 其余（socks、http 等本地型） | 无默认规则 |

前置条件：freedom 是最终出站（`sockopt.dialerProxy` 豁免且 `finalRules` 连带失效）。rs 无 dialerProxy，恒为最终出站；若未来引入链式出站需补此守卫（见 §5）。

### 2.2 默认私网集合（`GetPrivateIPMatcher`，18 段）

`0.0.0.0/8`、`10/8`、`100.64/10`（CGNAT）、`127/8`、`169.254/16`（含云 metadata）、`172.16/12`、`192.0.0.0/24`、`192.0.2.0/24`、`192.88.99.0/24`、`192.168/16`、`198.18/15`、`198.51.100.0/24`、`203.0.113.0/24`、`224.0.0.0/3`、`::/127`、`fc00::/7`、`fe80::/10`、`ff00::/8`。

**注意**：该集合宽于 v2ray 传统 `geoip:private`（rs 路由内置 9 段）：TEST-NET、基准段、组播/保留段都在默认黑洞范围内。两个集合并存：路由 `geoip:private` 语义不变，freedom 默认规则用 18 段。

### 2.3 求值顺序与判定

1. 用户 `finalRules` 依序求值，**首条命中生效**（allow 即放行、block 即黑洞），可覆盖默认；
2. 无用户命中则查默认规则；
3. IP 字面量目标直查；域名目标先解析，**任一解析结果命中 block 即整条黑洞**（保守于域名重公网轻私网的情况）；
4. 拨号后对实际 peer 地址复查（预检 DNS 失败恢复或拨号器另择地址的情形）；
5. 规则的 ip 维度不匹配未解析的域名地址（`matchIP` 仅对 `Family().IsIP()` 生效）；
6. 完全无规则时跳过预解析（零开销路径保留）。

### 2.4 黑洞行为

匹配 block 后不拨号：上行数据读弃、下行静默、连接挂住 `[min, max]` 随机时长（默认 30–90s，`blockDelay` 可配）后关闭。挂住时长随机化是反探测属性——扫描器无法区分被阻目标与慢目标，不建议优化掉。UDP：上游另在下行包源地址维度过滤（`PacketReader` 丢弃私网源包）且黑洞关联延迟关；rs 为已连接 socket（仅收对端包，源过滤冗余）且复用既有 `UdpOutbound::Blackhole`（永挂），两处差异见 §5，可观察行为一致（发包无回应）。

## 3. rs 侧实现

| 组件 | 职责 |
|------|------|
| `final_rule.rs` | `FinalRule` 编译与应用（action/network/port/ip/blockDelay 五维 AND）、默认规则映射与 18 段集合（`OnceLock` 惰性构表，复用 `IpIndex` 区间二分）、`FreedomBlockedStream`（写吞、读在采样时延后 EOF） |
| `handler/direct.rs` | `DirectConfig.final_rules` + `from_config`（解析 settings）；`connect_tcp`：预检（直查/解析逐 IP）→ 拨号 → peer 复查，blocked 返回 `DirectTcp::Blocked`；`connect_udp`：预检 + 解析结果检查，blocked 返回 `DirectUdp::Blocked`（dispatcher 映射为 `UdpOutbound::Blackhole`） |
| `config/outbound.rs` | `FreedomSettings`/`FinalRuleConfig`/`NetworkSpec`/`DelayRange`：JSON 形状对照 core（`action` 大小写不敏感必填；`network` 字符串/数组两式；`blockDelay` `"30-90"` 或整数，`from>to` 交换，对照 `Int32Range`；其余 freedom 键解析但忽略） |
| `router/`（`ip.rs`、`mod.rs`） | `compile_ip_patterns`（geoip:private/geoip:\<cc\>/CIDR 同语法同资产机制，错误消息带 `routing`/`freedom finalRule` 归属）；`IpIndex`/`GeoAssets`/`parse_port_list` 为 crate 内共享 |
| `dispatcher.rs` | `build` 以 `inbounds` 参数建入站 tag→协议映射（未 tag 入站以空串为键，首者生效）；`default_final_rule(inbound_tag)` 查协议得默认规则；freedom 两臂接线 |

黑洞决策日志对照 core：`blocked target: <dest>, blackholing connection for Xs`（info 级）。

## 4. 测试

行为钉子：

- `crates/xray-proxy/src/final_rule.rs`：18 段私网矩阵（v4 特殊段 + v6，公网不阻、域名不直判）、协议映射矩阵（含 `vless-reverse` block-all 与 socks/http 豁免）、五维 AND、配置形状（两式 network / `blockDelay`）、非法 action/network 拒绝、延迟范围采样与边界交换、allow 遮蔽默认、blocked 流写吞 + 延迟 EOF。
- `crates/xray-proxy/src/dispatcher.rs`：入站协议映射与默认规则查表。
- 端到端测试当前 NOT-RUN（当前树无对应 e2e）。

## 5. 与 xray-core 的行为差异与约束

1. **UDP 黑洞永挂 vs 上游延迟关**：可观察行为一致（发包无回应），rs 不复刻 30–90s 延迟关；
2. **UDP 下行包源过滤未复刻**：rs 已连接 socket 只收对端包，过滤冗余；若引入 unconnected socket 需补；
3. **dialerProxy 守卫未实现**：rs 无链式出站，引入时需按上游豁免 freedom 非最终出站的情形；
4. **入站 tag 映射**：多个未 tag 入站以首者协议生效（core 以 inbound 实例为准，rs 配置面不产生歧义场景）；
5. 域名目标「任一解析命中即黑洞」沿用上游保守语义，公网/私网混合解析的域名会被整体黑洞（上游一致，非 rs 独有）。

## 6. 迁移提示

合法代理环回/内网目标的部署（家宽回程、本机服务）需在 rs 的 freedom 出站显式放行，写法与 xray-core 相同：

```json
"outbounds": [{
  "protocol": "freedom",
  "settings": { "finalRules": [{ "action": "allow", "ip": ["127.0.0.0/8"] }] }
}]
```

或按需放行具体内网段/端口；`geoip:private`、`geoip:<cc>`、CIDR 均可作 ip 模式。
