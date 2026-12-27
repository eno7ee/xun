# DNS 出站劫持：protocol:"dns" 出站

> 行为对齐目标：xray-core v26.10.17（源码参考树 `xray-core-src/`）

## 1. 范围

路由把 DNS 查询流量（通常 `port: 53`）分流到 `protocol: "dns"` 出站时，出站就地终结查询：每条查询按规则矩阵裁决 hijack（经内部 DNS 模块应答）/ return（按 rCode 拒）/ drop（静默）/ direct（原样转发上游 DNS 服务器）。

**目标**：网关场景把内网客户端的 DNS 收拢到 rs 的 DNS 面——域名拦截（return / drop）、内外分流（direct + rewrite 上游）、缓存与 freedom 族策略全部生效。

**载体**：UDP 53 每数据报一条查询；TCP 53 是 UDP-over-TCP 帧（2 字节大端长度前缀），与 core `dns_proto` 相同——中继两端说同一种帧格式。

**范围外**：FakeDNS、DoH 上游、DoQ（QUIC 栈依赖）；legacy 键 `nonIPQuery` / `blockTypes` 解析期拒绝，见 §4。

## 2. core 语义基线（v26.10.17）

- **规则矩阵**（`proxy/dns/dns.go:141-151` applyRules）：规则序先匹配先赢，规则内 qType 与 domains AND，空维度全匹配；无规则命中时缺省：A/AAAA 走 Hijack(RCodeSuccess)，其余走 Return(RCodeSuccess)。
- **四 action**（`dns.go:240-290` Process）：parseQuery 失败丢包不断连；Drop 静默丢弃；Return 走 `rejectNonIPQuery`（用规则 rCode）；Hijack 对非 A/AAAA 报 "can only hijack A/AAAA records" 并 `rejectNonIPQuery`（同样用规则 rCode），A/AAAA 走 `handleIPQuery` 按族查询；Direct 把原报文写给上游。
- **应答构造**（`dns.go:313-355` handleIPQuery / `dns.go:393-410` rejectNonIPQuery）：header = ID + RCode + Response|RD|RA|AA（0x81C0），question 回显（builder 开压缩）；answers 按族过滤，携带记录 TTL。查询结果处理：`RCodeFromError` 只认 `RCodeError` 携带的 rcode（`features/dns/client.go`），其余错误归 0；rCode=0 且无记录且非 ErrEmptyResponse → 不发任何应答（客户端等超时）。
- **上游与改写**（`dns.go:155-200` Process）：rewriteNetwork / rewriteAddress / rewritePort 三维各自覆盖原目的地，network 缺省继承客户端侧 transport（`srcNetwork`）；上游经出站拨号器 `d.Dial(ctx, dest)`——域名 rewriteAddress 走拨号器解析，缺省系统解析；legacy network / address / port 在 Build 覆盖 rewrite*（`infra/conf/dns_proxy.go`），port 0 视为未设。
- **配置面**（`infra/conf/dns_proxy.go`）：`rules{action, qType(PortList 拼写), domain[], rCode(≤65535)}`、`userLevel` 接 policy 引擎；`nonIPQuery` / `blockTypes` 为 legacy（上游打弃用告警）；未知出站协议在配置构建期报错（`infra/conf/xray.go:86` "unknown protocol"）。
- **帧格式**（`common/protocol/dns/io.go`）：TCP 侧 2 字节大端长度前缀（TCPReader/TCPWriter）。

## 3. rs 设计

- **配置面** `crates/xray-proxy/src/config/outbound.rs`：`DnsOutboundSettings`（deny_unknown_fields）——rewrite* + legacy 三键（非空 legacy 覆盖显式键，core Build 顺序）、port 0=未设、`userLevel` 解析接受不生效（§4）、`nonIPQuery`/`blockTypes` 点名拒绝；`DnsOutboundRuleConfig{action, qType, domain, rCode}`；`QTypeSpec` untagged（Text = PortList 拼写，复用 `parse_port_list`；Number = 单值，>65535 拒绝）。
- **解析面** `crates/xray-proxy/src/dns.rs`：`query_with_ttl(domain, families) -> Option<(Vec<IpAddr>, u32)>`，TTL 随命中来源：hosts 10s、缓存命中剩余秒、串行查询取记录最小值；`query()` 为薄包装。
- **wire** `crates/xray-proxy/src/dns/wire.rs`：`parse_query`（头 + 首条 question；压缩指针名 / root 名 → None 丢包）、`build_answer`（flags 0x81C0、question 回显、按族过滤 A/AAAA、空 ips 即 reject）。
- **出站** `crates/xray-proxy/src/handler/dns_outbound.rs`：`DnsOutbound{tag, resolver, rules, rewrite}`；`apply_rules`（core applyRules parity，Hijack 携带规则 rCode）；`handle_query`（四 action 全部落 `DnsAnswer::{Frame, Fail}` sink，失败以 Fail 收口中继或上游拨号而不炸连接；解析失败丢包、连接存活）；`upstream_destination`（三维逐项覆盖；IP 字面量直接拨号，域名拨号期经 DNS 模块解析一次，§4；network 缺省继承客户端侧 transport）；`Upstream` 每中继惰性拨号一条、回程 pump 进 sink（TCP 拆帧，UDP 只收已拨 peer，其余地址视为噪声丢弃）。写入失败或回程任务已退出时，下一条 direct 查询重拨，不重放已写入的查询。
- **中继两端**：TCP `DnsStream`（AsyncWrite 抽帧喂 worker，AsyncRead 给应答重加 2 字节前缀——中继与客户端说同一帧格式；半帧超过 65535 拒绝；连接结束 abort worker）；UDP `DnsUdpEnd`（send 处理、recv 取答；recv 永不返回 0，上游关闭则挂起，由 UDP 关联空闲预算收口）。
- **调度接线** `crates/xray-proxy/src/dispatcher.rs`：`OutboundRef::Dns`；dns 出站必须配 dns 模块（编译期，缺则构建失败）；未知出站协议编译期拒绝（对齐 core "unknown protocol"，消除「配了协议但被静默丢弃」）；`udp_datagram.rs` 含 `UdpOutbound::Dns` 臂。

## 4. 与 xray-core 的行为差异（编译期拒绝均为本仓 fail-fast 惯例）

| 差异 | rs | core | 理由 |
|---|---|---|---|
| 应答 question 压缩 | 不压缩，逐标签直书 | builder.EnableCompression() | 语义等价的 wire 差异，解码方无感 |
| 解析失败 / 空结果的应答 | 恒回 RCODE0 空应答 | RCodeError 携带 rcode 时回该 rcode；rCode=0 的错误且无记录 → 不应答（客户端等超时） | rs 解析栈串行换服务器，不保留上游 rcode；统一空 NOERROR，观察面差异 |
| 域名 rewriteAddress 的解析 | 拨号期经 DNS 模块（hosts / 缓存 / 族策略生效） | 经出站拨号器，缺省系统解析 | rs 复用内部 DNS 面；IP 字面量两侧都直接拨号 |
| `dotless:` / `ext:` 前缀 | 编译期拒绝 | 合法（dotless 无点域名 / ext: EDNS0 载荷） | 未实现；响亮拒绝优于静默缺功能 |
| `nonIPQuery` / `blockTypes` | 编译期拒绝并指路 rules | legacy 告警继续接受 | 上游已弃用；静默翻译两套语义风险高 |
| `userLevel` | 解析接受，无行为 | 接 policy 引擎限速 | rs 无 policy 面；键位兼容保留 |
| 未知 settings 键 | deny_unknown_fields 解析期报错 | JSON 未知键静默忽略 | 「不静默忽略」策略；误配提前暴露 |
| 未知出站协议 | 编译期拒绝 | 配置构建期报错（xray.go:86） | 语义对齐 |

与 xray-core 一致项：规则矩阵与缺省（A/AAAA 走 hijack、其余走 return(0)）、四 action 行为、hijack×非 A/AAAA 用规则 rCode 拒、应答 flags 0x81C0 含 AA、UDP-over-TCP 帧、network 缺省继承客户端 transport、port 0 视为未设、解析失败丢包不断连。

## 5. 测试

行为钉子：

- `crates/xray-proxy/src/dns/wire/tests.rs`：`parse_query` 读头 + 首问、malformed / root 拒绝、`build_answer` hijack 布局含 flags 0x81C0、reject 与族过滤。
- `crates/xray-proxy/src/config/outbound.rs`：rewrite/rules 形状解析、legacy 覆盖顺序、未知键与 legacy 键拒绝。
- `crates/xray-proxy/src/dispatcher.rs`：未知出站协议构建失败、dns 出站缺 dns 模块构建失败。
- `crates/xray-proxy/src/handler/dns_outbound.rs`：TCP `DnsStream` 帧应答回环（hosts 应答）、hijack×非 A/AAAA 按规则 rCode 拒（UDP 面）。
- `crates/xray-bin/tests/dns_hijack_e2e.rs`：UDP 劫持与变异（规则 drop 某域名后同关联其它域名仍被本地应答；plain 配置下同域名得空 NOERROR）；UDP 矩阵（drop 后关联存活 / direct 透传 / return 回 rCode 5）；TCP 矩阵（hijack 不漏上游 / drop 存活 / return rCode 5 / direct 帧透传）；rs↔core parity（同配置同假上游，对照 ip 集合与 rcode）。
- 端口块：`dns_hijack_e2e` 19315-19319（19319 为 parity 用 xray-core 监听；假上游绑临时端口，避免并行测试互抢 bind）。
