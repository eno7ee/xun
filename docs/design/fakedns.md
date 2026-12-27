# FakeDNS

> 行为对齐目标：xray-core v26.10.17（源码参考树 `xray-core-src/`）

## 1. 范围

网关把客户端 DNS 收拢后（通常配 dns 出站劫持），客户端拿到的 A 记录可以由 FakeDNS 从池内分配——连接目标因此保留域名信息，路由按域名分流、日志按域名记名，即便流量本身只有 IP。rs 覆盖四部分：

- **dns 上游 `"fakedns"`**：模块查询按族从池内分配 fake IP（TTL 1，永不写缓存）；
- **顶层 `"fakeDns"` 池配置**：单池对象或池数组（`ipPool` / `poolSize`），未配置时按 dns servers 是否含 fakedns 自动补核心默认池；
- **嗅探 `destOverride: "fakedns"` / `"fakedns+others"`**：落池 IP 反查命中时，路由与拨号目标换成池内域名（免载荷）；落池未命中时载荷嗅探照常跑且不受 destOverride 过滤（"fake DNS missed" 兜底）；
- **sniffing `domainsExcluded`**：排除域名命中整个替换不应用；UDP 中继的落池反查（dispatcher `open_udp`）。

**范围外**：DoH 上游、DoQ；载荷嗅探器集合与预算：TCP http/tls/bittorrent，UDP quic/utp。

## 2. core 语义基线（v26.10.17）

- **落池反查为免载荷 metadata sniffer**（`app/dispatcher/fakednssniffer.go`）：`GetDomainFromFakeDNS(目标IP)` 命中时返回 `{protocol:"fakedns", domain}`，**SNI 不参与**（payload 链头部 `fakeDNSThenOthers` 反查命中即短路）；未命中但 IP 落池 CIDR 时跑载荷嗅探，得 `{protocol:"fakedns+others", domain:SNI}`；IP 不在池时 ErrNoClue 落回普通嗅探链。
- **应用判定**（`app/dispatcher/default.go:304-317` TCP 与 `:355-368` DispatchLink/UDP 同构）：`routeOnly && protocol 非 fakedns(+others) && 目标非落池` 时只换路由（`ob.RouteTarget`），否则连拨号一起换（`ob.Target`）——即 **routeOnly 不抑制 fake 目标替换**。**"fake DNS missed" 兜底**（`default.go:251-253`）：destOverride 含 fakedns 且目标落池时，嗅探协议不必匹配 destOverride 即应用（bittorrent 除外）。composite 合成（`default.go:378-435` sniffer()）：metadata 与 content 双成功时 Domain 取 fakedns 域名，`content.Protocol` 取载荷嗅探器协议；但反查命中时 content 相也命中同一反查（该 sniffer 在 payload 链头部），实际恒 `protocol:"fakedns"`，单次反查观察等价。
- **domainsExcluded**（`default.go:237`）：嗅探域名（小写）命中 → `shouldOverride` 返回 false，该结果的替换不应用；`content.Protocol` 在 core 仍写入。
- **池实现**（`app/dns/fakedns/fake.go` + `common/cache/lru.go`）：单池由 CIDR、LRU（domain→IP）与 value→key 反查索引组成。分配地址为网络地址加 `now_ms % 2^host_bits`（host_bits < 64 时取模），向后线性探测（跳过已用，越界回绕网络地址）。**IsIPInIPPool 为 CIDR 包含，与 LRU 无关**。反查 `GetKeyFromValue` **提升 LRU**，碰撞探测 `PeekKeyFromValue` **不提升**。容量校验 `(size).log2() >= host_bits` 不满足即拒绝（"LRU size is bigger than subnet size"）。Put 满逐出链尾（双索引同删）；`GetFakeIPForDomain` 命中即返回既有 IP（Get 语义，提升）。
- **DNS 上游**（`app/dns/nameserver_fakedns.go`）：`"fakedns"` server → `GetFakeIPForDomain3(domain, v4, v6)` 按族分配（族不匹配回空 → `ErrEmptyResponse` → 落下一服务器）；**TTL=1**；`IsDisableCache()=true`——应答不进缓存，否则 LRU 逐出后缓存回死 IP。
- **默认池自动补全**（`infra/conf/fakedns.go:73-119` PostProcessing）：dns servers 含 fakedns 且未配 `fakeDns` → 按 queryStrategy 自动补：`UseIP` → `198.18.0.0/15` + `2001:2::/48` 各 32768；`UseIPv4`/`UseIPv6` → 对应单池 65535（`features/dns/fakedns.go:15-16` 常量）；未知 queryStrategy 拼写按 UseIP 处理（switch 缺省）。
- **配置面**：顶层键 **`fakeDns`**（`infra/conf/xray.go:472`），单对象或数组 `{ipPool, poolSize}`（untagged，`infra/conf/fakedns.go`）；destOverride 的 `"fakedns"` / `"fakedns+others"` 拼写归一（`xray.go:83-84`）；**core 对「fakedns destOverride 但无引擎」静默忽略**；domainsExcluded 支持 full:/domain:/regexp:/geosite:/bare（子串）前缀（`geodata.DomainReg.BuildDomainMatcher`，子串缺省）。

## 3. rs 设计

- **引擎** `crates/xray-proxy/src/fakedns.rs`：`FakeDnsEngine{pools}` + `FakeDnsPool`（slab 双链 LRU：`HashMap<String,usize>` by_domain / `HashMap<IpAddr,usize>` by_ip + `Vec<Node>` + free list；Get / get_key_from_value 提升、peek 不提升、put 满逐尾双删）；`from_config(&FakeDnsConfig)` / `from_pools(vec![(cidr,size)])`（自动补默认池用）；方法 `is_ip_in_pool`（纯 CIDR）/ `get_fake_ip_for_domain(domain, v4, v6)`（按族，族不匹配贡献空）/ `get_domain_from_fake_dns(ip)`（提升）。地址算术 u128（v4 低 32 位、v6 全宽），core big.Int 语义不变。零新依赖。
- **配置面** `config.rs`：`Config.fake_dns: Option<FakeDnsConfig>`（rename `fakeDns`；顶层未知键维持容忍）；`FakeDnsConfig` untagged {Single, Multi}；`FakeDnsPoolConfig{ipPool, poolSize:i64}` deny_unknown_fields，字段缺省解析、空池/零尺寸在引擎编译期拒绝（core Start 的 "invalid fakeDNS setting" 前置化）；`SniffingConfig` 加 `domainsExcluded`；`metadataOnly` / `ipsExcluded` 维持拒绝（范围外）。
- **编译重排** `compile.rs compile()`：共享一个 GeoAssets → ①`compile_fakedns`（显式配置优先；否则 dns servers 含 fakedns 时按 QueryStrategy lenient 解析自动补默认池——未知拼写回落 UseIP）→ ②`DnsResolver::from_config(cfg, geo, fakedns)` → ③逐入站 `compile_sniffing(inbound, geo, fakedns)` 返回编译好的 `Sniffing`（flags + domains_excluded 匹配器（compile_domain_matcher，bare=子串，core geodata 同）+ engine + fakedns flag；**fakedns destOverride 而 engine 缺失 → 编译期报错**，core 静默忽略，差异见 §4）→ ④`Dispatcher::build_with_dns(..., sniffings: HashMap<tag, Sniffing>)`。
- **嗅探三相** `sniff.rs`：`Sniffing` 加 `fakedns: bool / domains_excluded: Vec<DomainMatcher> / fake: Option<Arc<FakeDnsEngine>>`；`SniffProtocol` 加 `Fakedns("fakedns")` / `FakednsOthers("fakedns+others")`；`is_disabled()` 为 `!enabled`（单一门控；`Sniffing` 另含 `tls` / `http` / `quic` / `route_only` flag，`destOverride` 拼写映射各 flag）。`fake_phase(destination) -> FakePhase{Hit(domain) | InPool | Excluded | No}`（免读字节）：
  - **Hit**：route = dial = 池域名（routeOnly 不抑制），protocol=`Fakedns`，流上只回放种子字节（种子归门管，session.rs `seed_consumed` 语义不变）；
  - **InPool**：载荷相 any-hit 应用（probe(true,true) 旁路 wants）、protocol=`FakednsOthers`、dial 不被 routeOnly 抑制；
  - **Excluded**：整个应用被否决 = unchanged（含 fakedns 池域名），不是「只跳过拨号替换」；
  - **No**：不在池 / fakedns 关 → 基线嗅探行为原样（wants 过滤）。
  `sniff_seed`（mux）同构加 fake 相；排除检查对任何嗅探域名（小写）生效。
- **DNS 上游** `dns.rs`：`NameServer` 改 enum {Network{...}, Fakedns{domains, skip_fallback}}；`parse_nameserver_address` 返回 `NameserverTarget{Network(Protocol, ServerAddress), Fakedns}`（剥 scheme 后 host 段 `fakedns` 大小写不敏感即命中，port 忽略）；`DnsResolver` 加 `fakedns: Option<Arc<FakeDnsEngine>>`，`from_config` 第三参，fakedns server 无 engine → 编译期报错；`query_server` Fakedns 臂 → 按族分配，空 → None 落下一服务器（ErrEmptyResponse parity）；**串行循环中 fakedns 结果跳过 cache_put**（TTL 恒 1，`IsDisableCache` parity——否则 LRU 逐出后缓存回死 IP）。
- **UDP 中继** `dispatcher.rs`：字段 `sniffings: HashMap<String, Sniffing>` + 访问器 `sniffing(tag)`，handlers 克隆同一条目；TCP 侧 handlers（socks/http/dokodemo/vless/reality-vless）从 `dispatcher.sniffing(tag)` 取编译好的门，测试用 ad-hoc dispatcher 时降级 `from_config` 现场编译。UDP 路径走 `Sniffing::udp_route` 四相：
  - **Hit**：route=dial=池域名，protocol=`fakedns`（core DispatchLink UDP 分支 parity）；
  - **InPool**：首个数据报跑 `probe_udp`（quic/utp，core 顺序，旁路 destOverride 过滤）。载荷域名命中 → route=dial 换域名 + protocol=`fakedns+others`（域名被 `domainsExcluded` 排除则整个否决）；仅协议命中 → 目的地原样，metadata 仍携带 `fakedns+others`；
  - **Excluded**：整体否决；
  - **No（未落池）**：同跑 `probe_udp`。域名命中按 `wants` 门控换路由（routeOnly 只保 dial），metadata 无条件写（core 写入点在 shouldOverride 之前）。
- **拨号面**：落池 IP 反查/嗅探均未命中 → 原样拨 fake IP（core parity，不特判）。

## 4. 与 xray-core 的行为差异（编译期拒绝均为本仓 fail-fast 惯例）

| 差异 | rs | core | 理由 |
|---|---|---|---|
| destOverride fakedns 无引擎 | 编译期报错 | 静默忽略该 override（xray.go 不校验） | 「配了协议但被静默丢弃」消除 |
| domainsExcluded 的 protocol 写入 | 排除命中 → protocol 也不写（unchanged） | `content.Protocol` 仍写入（写入点在排除检查之前） | rs 模型把排除视为整连接否决；观察面差异是 protocol 路由维度对被排除域名不再命中 |
| 排除检查粒度 | 反查/嗅探域名一命中即否决整连接（含后续载荷相） | 逐结果否决：metadata 结果被排除后 content 相继续跑，另一个未排除域名仍可应用 | rs 简化；实际 SNI 与反查域名不一致时才有观察差异 |
| destOverride 仅 `["fakedns+others"]` 的反查命中 | 应用（route=dial=池域名） | 不应用（prefix 判定要求 `fakedns` 精确拼写，bypass 亦然） | rs 把两种拼写都视为 fakedns flag；实际配置两种拼写并存 |
| `fakeDns` 池字段缺省 | 解析接受（serde default），空 ipPool / poolSize≤0 编译期报错 | 解析接受，Start 时 "invalid fakeDNS setting" | 同为启动期响亮失败，时点前置 |
| 反查/嗅探域名大小写 | 池键按查询侧小写存取（dns 路径已小写）；排除匹配小写 | 池键原样存取；排除匹配小写 | rs DNS 路径域名恒小写（既有行为）；嗅探 SNI 原样参与反查，大小写不一致反查未命中，与 core 同 |

与 xray-core 一致项：分配算法（基址 + now_ms 取模 + 线性探测 + 越界回绕）、命中即返回既有 IP、IsIPInIPPool 纯 CIDR、反查提升 / 探测不提升、LRU 满逐尾双删、容量上界校验与文案、TTL=1、fakedns 应答不进缓存、族不匹配落下一服务器、自动补池的族矩阵与容量（32768×2 / 65535）、默认池常量（198.18.0.0/15、2001:2::/48）、domainsExcluded 前缀语法、routeOnly 不抑制 fake 目标替换、落池/未落池的载荷相与 protocol metadata 写入（TCP `probe`、UDP `probe_udp`，`Sniffing::udp_route` InPool/No 两臂）。

## 5. 测试

行为钉子：

- `crates/xray-proxy/src/fakedns.rs`：分配基址 + 探测跳过 + 越界回绕、反查提升 vs 探测不提升、池成员纯 CIDR 边界、族过滤、LRU 满逐出双索引、多池反查归属、v6 池、坏池配置拒绝矩阵。
- `crates/xray-proxy/src/dns/tests.rs`：fakedns nameserver 拼写解析（含 port 忽略）、TTL=1 且不写缓存、族不匹配落下一服务器。
- sniff 的 domainsExcluded / ipsExcluded / metadataOnly 拒绝与 FakeDNS 三相矩阵当前 NOT-RUN（当前树无对应单测入口）。
- `crates/xray-proxy/src/compile.rs`：fakedns 无引擎拒绝、显式池正例含坏池矩阵、dns server 自动补池、`FakeDnsConfig` 单/多池形状。
- 端到端测试当前 NOT-RUN（当前树无对应 e2e）。
