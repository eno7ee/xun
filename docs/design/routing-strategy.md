# 路由 domainStrategy 与 protocol 维度

> 行为对齐目标：xray-core v26.10.17（本地源码树 `xray-core-src/`）

## 1. 范围

顶层 `routing.domainStrategy`（AsIs / IPIfNonMatch / IPOnDemand）+ 路由规则 `protocol` 维度。解析走 DNS 模块，protocol 值来自嗅探结果；AsIs 保持既有行为（规则一遍判定，无解析）。

范围外（§4）：`SkipDNSResolve` 防解析环标记；fakedns 嗅探器。

## 2. core 语义基线（v26.10.17）

- **策略拼写**（`infra/conf/router.go:78-92`）：`resolveDomainStrategy` 对配置串 ToLower 后匹配，各策略带别名；缺省与未知拼写均静默回落 AsIs。
- **决策序**（`pickRouteInternal`，`app/router/router.go:201-233`）：按序遍历规则，首条命中胜。IPOnDemand 进入路由即挂 DNS 客户端（`router.go:208-210`），遍历遇含 IP 条件的规则且目标为域名时，先解析一次再判该规则，单决策内缓存。IPIfNonMatch 第一遍全部未中且目标是域名时解析一次，按序**重走全部规则**（无额外门控，`router.go:219-230`）。`r.dns` 由 DNS app 经 `Router.Init` 注入。
- **解析族**：解析按 A + AAAA 双族请求（`features/routing/dns/context.go` 的 ResolvableContext）；core DNS 串行查询，任一族无应答会等该服务器超时，两族皆空判整次解析失败（复现约束见 §5 假 DNS 约束）。
- **protocol 写入点**（`app/dispatcher/default.go:295-298`）：嗅探启用且任一启用 sniffer 命中即 `content.Protocol = result.Protocol()`（"http" / "tls" 等），**赋值在 destOverride / routeOnly 判定之前**——routeOnly 不抑制 protocol。读取在 `features/routing/session/context.go:114-120`。
- **protocol 匹配**（`app/router/condition.go:233-264`）：规则值按前缀匹配（strings.HasPrefix），任一条目命中即中；与规则内其他维度 AND。
- **UDP**：UDP 首包同样探测并写 protocol 元数据（`app/dispatcher/default.go:352-356`）。

## 3. rs 实现

- **`crates/xray-proxy/src/router/mod.rs`**：
  - `DomainStrategy { AsIs, IpIfNonMatch, IpOnDemand }`，缺省 AsIs；`parse` 对配置串 `to_ascii_lowercase` 后匹配 `asis` / `ipifnonmatch` / `ipondemand`，未知拼写启动期拒绝（差异见 §4）。
  - `Router` 持有 `domain_strategy` 与 `has_ip_rules`（编译期统计是否存在含 IP 条件的规则），`from_config` 单点解析。
  - `route_with_dns` 单一规则遍历镜像 pickRouteInternal：IPOnDemand 遇 IP 规则且目标为域名时按需解析；IPIfNonMatch 一遍全未中 + 域名目标 + `has_ip_rules` 门控 → 解析一次（`Families::BOTH`）→ 按序重走全部规则。`pub async fn route` 是无 DNS 的公开门面（委托 `route_with_dns(ctx, None)`；`DnsResolver` 为 pub(crate) 类型，不进 pub 签名）。
  - 每决策解析缓存：`RoutingContext.resolved_ips`（私有）。空结果与失败同样写入槽，单决策内不重试（镜像 core 的 hasError 语义）；AsIs 永不解析。
  - protocol 维度：`ctx.sniffed_protocol` 对规则条目做前缀匹配，任一命中即中，与其他维度 AND。
- **`crates/xray-proxy/src/sniff.rs`**：`SniffRoute.protocol: Option<SniffProtocol>` 在 `sniff_tcp` / `sniff_seed` 命中时写入（写入点镜像 default.go:295-298，routeOnly 不抑制）；`protocol_str()` 供 handler 传参。
- **`crates/xray-proxy/src/dispatcher.rs`**：`Dispatcher` 持有 `dns: Option<Arc<DnsResolver>>`（`build_with_dns` 注入，freedom 出站仍各持 clone）；`route` / `resolve` 为 async 并接 `&mut RoutingContext`；`connect_tcp_routed` 带 `sniffed_protocol` 参数，`connect_tcp` 与 UDP 路径按嗅探结果传入。
- **`crates/xray-proxy/src/config/routing.rs`**：`RoutingRule.protocol: Option<Vec<String>>`；`RoutingConfig` 与 `RoutingRule` 均为 `deny_unknown_fields`——`balancers` / `script` 等未实现键启动期报错（差异见 §4）。
- **`RoutingContext` 结构决策**：字段用 `&mut` + 普通字段而非 `RefCell`——`RefCell` 令 `RoutingContext !Sync`，跨 await 持引用的 future 不再 Send，全部 async handler 编译失败。
- **handler 接线**：`handler/session.rs`、`handler/http.rs`、`handler/socks.rs`、`handler/mux_inbound.rs`、`handler/dokodemo.rs` 五处入站把 `sniffed.protocol_str()` 传入 `connect_tcp_routed`。

## 4. 与 xray-core 的行为差异

| 差异 | rs | core | 理由 |
|---|---|---|---|
| 未知策略拼写 | 启动期响亮拒绝 | ToLower 后静默回落 AsIs | 本仓配置面惯例：不静默忽略——拼写错误静默降级会改变分流行为且无提示 |
| `SkipDNSResolve` | 结构性不实现 | 规则侧防解析环标记 | 环场景在 rs 不存在：hosts 域名值（重定向）编译期拒绝；每决策解析缓存对空/失败不重试 |
| IPIfNonMatch 二遍门控 | 无 IP 规则（`has_ip_rules` 假）时跳过二遍 | 无门控，恒重走全部规则 | 无 IP 规则时二遍不可能新增命中；行为等价，省一次全遍历 |
| routing 配置结构 | `deny_unknown_fields` | 未知键静默忽略 | `balancers` / `script` / `user` / `attr` 等未实现键改变分流语义，静默忽略会得到「看起来配了、行为是默认」的误分流 |

## 5. 行为钉子（测试）

- `crates/xray-proxy/src/router/tests.rs`：策略矩阵——IPOnDemand 单决策解析一次、IPOnDemand 无 DNS 时 IP 规则仅按字面量、IPIfNonMatch 仅全未中后解析、解析失败单决策内终结不重试、AsIs 有 DNS 也不解析；protocol 前缀 / 列表任一命中、与 domain 维度 AND；三策略拼写表（大小写不敏感）。
- `crates/xray-proxy/src/compile.rs`（单测）：三策略全部接受、未知策略启动拒绝、未知 routing 键启动拒绝。
- e2e 当前 NOT-RUN（当前树无 routing strategy e2e）。
- 假 DNS 约束：e2e 假 DNS 必须对 AAAA 回空应答（ancount=0）——core 串行查询 A + AAAA，任一族无应答会等超时使整次解析判失败；rs 解析器对 AAAA 无应答宽容。
