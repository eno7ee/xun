# 出站负载均衡 / failover：balancer 简版

> 行为对齐目标：xray-core v26.10.17（源码参考树 `xray-core-src/`）

## 1. 范围

路由规则命中后指向 **balancer**（一组出站候选 + 选择策略 + 兜底出站），每次连接 / UDP 会话由策略挑一个候选出站。Xray 语义下的 failover 不是独立开关，而是 balancer + `fallbackTag` 的组合效果。

**目标**：软路由 / 网关场景下多上行（多个 VLESS/REALITY/freedom 出站）间分担负载与配置面兜底；出站集合静态（编译期确定）。

**场景**：多上行分担（round-robin / random 摊流量）、分组分流（`selector` 前缀把出站分组、不同规则指向不同组）、兜底（`fallbackTag` 指向备用出站）。

**简版边界**：本版覆盖选择面（选谁）；探测面（谁活着）不做——`leastPing` / `leastLoad` 与存活过滤依赖 core Observatory 探测子系统（`app/observatory/`），本版解析期拒绝。无探测时 random / roundRobin 不做存活过滤，与 core「无 observatory 配置」下行为一致。

**本期不做**：Observatory / burst 观测（`leastPing`、`leastLoad`、存活过滤的前置）、运行时 override（`balancing_override.go`，API 面）、webhook / lua script（`webhook.go` / `lua.go` / `script.go`）、balancer 热更新（`ReloadRules`）。

## 2. core 语义基线（v26.10.17）

- **配置面**（`infra/conf/router.go:11-32`）：`routing.balancers: [{tag, selector[], strategy: {type, settings}, fallbackTag}]`；`tag` 必填、`selector` 空列表报错；strategy type 小写归一，缺省为 `random`，合法拼写为 `random`、`roundrobin`、`leastping`、`leastload`，未知值报错（router.go:40-41）；settings 由 `strategyConfigLoader` 按类型加载（`infra/conf/router_strategy.go:20-25`）——random / roundrobin / leastping 都是 `strategyEmptyConfig`（任意 settings 内容被忽略），leastload 才有结构化 settings（costs/baselines/expected/maxRTT）。
- **规则引用**（`infra/conf/router.go:130,175-181`）：`outboundTag` 与 `balancerTag` 互斥语义——switch 先判 outboundTag 非空则用之（**两者都设置时 outboundTag 静默胜出**），两者都空报 "neither outboundTag nor balancerTag"（router.go:179）；balancerTag 引用不存在的 balancer → 规则加载报错（`app/router/router.go:146-151`）。
- **selector 匹配**（`app/proxyman/outbound/outbound.go:164-181`）：**`strings.HasPrefix(tag, selector)` 前缀匹配**，非正则；候选 tag 排序后返回（`sort.Strings`），并按 selector 列表缓存。
- **运行时挑选**（`app/router/balancing.go:95-119`）：先 `SelectOutbounds`（selector 过滤），再 override（API 面置位则直用），最后 `strategy.PickOutbound(candidates)`；策略返回空串或出错时用 `fallbackTag`（有则兜底、日志 "fallback to [...]"），无 fallbackTag 则报错 "balancing strategy returns empty tag"，`PickRoute` 失败。
- **PickRoute 失败语义**（`app/dispatcher/default.go:455-462,483-488`）：路由失败（含 balancer 空选）与无规则命中（`ErrNoClue`）同路径——日志 "default route for [...]"，落回**默认出站**（`ohm.GetDefaultHandler()`，即第一个出站）。
- **策略实现**：`random` 为均匀随机 `candidates[dice.Roll(n)]`（`strategy_random.go`）；`roundRobin` 为互斥锁下 `tags[index % n]` 后 index 递增（`balancing.go:46-83`，index 从 0 起）；两者的存活过滤都只在 Observatory 注入后生效（`InjectContext`，fallbackTag 设置时才拉起 observatory——上游实现怪癖），无 observatory 报告时 candidates 原样通过。
- **挑选粒度**：TCP 每连接、UDP 每会话各一次 `PickRoute`（`app/dispatcher/default.go:456` 单一调用点，UDP 会话各自派发）。

## 3. rs 设计

- **`crates/xray-proxy/src/config/routing.rs`**：`RoutingConfig.balancers: Vec<BalancerConfig>`（`#[serde(default)]`，deny_unknown_fields 保持）；`BalancerConfig {tag, selector: Vec<String>, strategy: Option<BalancerStrategy>, fallback_tag: Option<String>}`；`BalancerStrategy` 枚举（`Random` 缺省 / `RoundRobin`，拼写小写归一）——`leastping` / `leastload` 解析期响亮拒绝（本版不支持，差异见 §4）；`strategy.settings` 非空对象拒绝（core 对空策略忽略任意 settings，rs 惯例响亮）。`RoutingRule` 增 `balancerTag: Option<String>`。
- **`crates/xray-proxy/src/compile.rs`**（routing 校验）：每条规则 `outboundTag` / `balancerTag` 都空 → 拒绝（core 同）；都设置 → 拒绝（core 静默取 outboundTag，差异见 §4）；`balancers` 为合法配置键（不在未知键拒绝之列）。
- **`crates/xray-proxy/src/router/mod.rs`**：`CompiledRule` 目标为 `target: RuleTarget`（`Tag(String)` / `Balancer(String)`）；`route_with_dns` 命中规则返回目标（tag 或 balancer tag）；`referenced_outbound_tags` 只收直接出站引用，另有 `referenced_balancer_tags`。
- **`crates/xray-proxy/src/dispatcher.rs`**：`build_with_dns` 在出站表建成后构建 `balancers: HashMap<String, Balancer>`（candidates = 出站 tag 按 core `sort.Strings` 语义排序后做前缀过滤，保证 roundRobin 序列与 core 可对照）；校验链：规则引用的 balancer 存在、fallbackTag 存在于出站表、**selector 前缀匹配至少一个出站 tag（零匹配编译期拒绝——fail-fast；core 是运行期空候选→fallback/默认出站）**；`resolve()` 拿到路由目标后若为 balancer tag 则挑选：`random` = `rand::thread_rng().gen_range` 均匀取样，`roundRobin` = `AtomicUsize` fetch_add 取模（并发下顺序近似轮转，与 core 互斥锁版本观察等价）；挑选失败无路径可达（候选集编译期非空），fallbackTag 为配置面兼容保留（无探测时无触发路径）。UDP 路径 `open_udp` 每 session 挑选一次（与 core 粒度一致）。stats 归因用挑中的出站 tag。
- **默认出站**：不经 balancer；balancer 挑选失败不可达（候选编译期非空），故 core 的「挑选失败落默认出站」路径 rs 无对应（§4）。

## 4. 与 xray-core 的行为差异（编译期拒绝均为本仓 fail-fast 惯例）

| 差异 | rs | core | 理由 |
|---|---|---|---|
| `leastping` / `leastload` 策略 | 解析期拒绝 | 合法（依赖 Observatory） | 响亮拒绝优于静默缺功能 |
| selector 零匹配 | 编译期拒绝 | 运行期空候选 → fallbackTag / 默认出站 | 出站集合编译期静态，可前置校验；fail-fast |
| outboundTag 与 balancerTag 都设置 | 编译期拒绝 | outboundTag 静默胜出 | 不静默忽略（本仓惯例） |
| `strategy.settings` 非空 | 编译期拒绝 | 空策略类型下忽略任意内容 | 同上 |
| balancer 挑选失败的落点 | 不可达（候选编译期非空） | PickRoute 失败 → 默认出站 | 编译期校验消除运行期失败路径 |
| `fallbackTag` 实际可达性 | 配置面兼容保留，当前无触发路径（无探测面） | 空候选 / 全不健康时触发 | 保留键位语义，探测面在范围外 |
| selector 匹配语义 | 前缀匹配（HasPrefix parity）+ 候选排序 | 同 | 一致，无差异 |
| 挑选粒度 | TCP 每连接 / UDP 每会话 | 同 | 一致，无差异 |

黑洞观察面：rs 排空在途字节后干净 EOF，core 不排空（在途探针字节使关闭变为 RST）；`classify_connect` 将两者都归类为黑洞（见 `socks::assert_connect_blackholed`）。

## 5. 测试

行为钉子：

- `crates/xray-proxy/src/config/routing.rs`：balancer 配置全形状解析（保留原始拼写）、策略缺省与大小写归一、`leastping` / `leastload` / `mru` 解析期拒绝、`strategy.settings` 空/非空形状。
- `crates/xray-proxy/src/router/mod.rs`：规则目标互斥（都设/都空拒绝）、`balancerTag` 规则路由到 `RuleTarget::Balancer`、缺省仍为 `Tag`。
- `crates/xray-proxy/src/dispatcher.rs`：roundRobin 排序后轮转含回绕 `[a,b,c,a]`、random 双候选分布、六类构建拒绝、规则引用未知 balancer 拒绝、fallbackTag 配置面兼容不触发。
- 端到端测试当前 NOT-RUN（当前树无对应 e2e）。
