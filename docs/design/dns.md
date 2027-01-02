# DNS 模块与 freedom domainStrategy

> 行为对齐目标：xray-core v26.10.17（源码参考树 `xray-core-src/`）

## 1. 范围

顶层 `dns` 配置面（`servers` / `hosts` / `queryStrategy` / `disableCache`）+ freedom 出站 `domainStrategy` / `targetStrategy` 拨号地址族策略。DNS 模块覆盖：UDP/TCP/DoH nameserver（带域名过滤）、静态 hosts、单实例响应缓存、串行查询与域名优先排序。freedom 旋钮覆盖：UseIP* / ForceIP* 十族拼写，缺省 AsIs 交系统拨号；TCP 与 UDP 拨号路径同语义。

本期不做（解析期响亮拒绝）：DoQ/`localhost` 上游、`clientIp` / `disableFallback` / `tag`、`queryStrategy: UseSys`、hosts 域名值重定向。DoH 上游见本文 §2–§5。

## 2. core 语义基线（v26.10.17）

- **配置面**（`infra/conf/dns.go`）：`dns{servers, hosts, clientIp, queryStrategy, disableCache, disableFallback, tag}`。nameserver 对象 `{address, port, domains, skipFallback, ...}`，`domains` 缺省 **Substr** 匹配（`ParseDomainRules(Domains, Domain_Substr)`）；hosts 键缺省 **Full** 匹配（`ParseDomainRule(rule, Domain_Full)`），值可为 IP 或域名（域名 = 重定向续查）。
- **queryStrategy 拼写**（`resolveQueryStrategy`，`infra/conf/dns.go:398-411`）：`useip` / `use_ip` / `use-ip`、`useipv4` 系八拼写、`useipv6` 系八拼写、`usesys` 系六拼写；**未知值宽松默认 USE_IP**（rs 拒绝，§4）。
- **查询语义**（`app/dns/dns.go` queryIP）：先对 FQDN 去尾点，queryStrategy 与调用方请求族取交集，双 false 即硬空（`ErrEmptyResponse`）；然后 **hosts 先行**：命中 IP 记录 TTL=10 返回，命中但无符合请求族的地址即硬空、**不再查服务器**，命中域名值则替换域名续查 nameserver。随后**串行查询** `sortClients`：域名过滤命中者优先（配置序），其后未命中且非 `skipFallback` 者按配置序，两者全空回落 `servers[0]`；首个非空结果胜，全部为空时返回空响应。
- **缓存**：per-client recordCache，键含请求族（IPOption）；TTL 取记录最小值，0 不缓存。
- **freedom 旋钮**（`infra/conf/freedom.go` Build）：`targetStrategy` 非空优先于 `domainStrategy`；拼写集 `asis`/``/`useip`/`useipv4`/`useipv6`/`useipv4v6`/`useipv6v4`/`forceip`/`forceipv4`/`forceipv6`/`forceipv4v6`/`forceipv6v4`，未知报 `unsupported domain strategy: <值>`。**注意**：freedom proto 级 `DomainStrategy` 字段在上游已无消费方——实际旋钮是 `streamSettings.sockopt.domainStrategy` → dialer 层（`transport/internet/dialer.go`）。
- **策略表**（`transport/internet/config.go`）：11 行 `{strategy, prefer, fallback}`——AsIs 一行 + Use 五行 + Force 五行；`prefer` 决定首次查询族（both/4/6），`fallback` 决定空结果后的重查族（none/4/6）。
- **dialer 路径**（`transport/internet/dialer.go:245-263`）：仅当 `HasStrategy()` 且目标是**域名**才解析；`LookupForIP` 按 prefer 族查询，空且 HasFallback 时以 fallback 族重查，仍空 = `ErrEmptyResponse`；失败时 **Force 报错、Use 落系统拨号**（dest 原样交系统 dialer）；成功随机取一 IP（`ips[dice.Roll(len(ips))]`）替换目的地。`GetDynamicStrategy` 仅 UDP + freedom 场景触发（范围外，§4）。
- **finalRules 预检**（`proxy/freedom/freedom.go:291-331`）：`resolveStrategy` 有策略时预检走 `LookupForIP`，错误仅记日志（Force 则重试失败）；无策略走 `net.DefaultResolver`。两条路径解析失败都不 block，拨号自决。
- **DoH 上游**（`app/dns/nameserver_doh.go`）：scheme 分派在 `app/dns/nameserver.go:56-64`——`https://` / `https+local://`（TLS）与 `h2c://` / `h2c+local://`（明文 prior-knowledge）；`+local` 变体以 `nil` dispatcher 构造（nameserver.go:60-63），语义为 DoH 连接自身免经 dispatcher 路由。传输为长连 HTTP/2（keepalive ping，`ReadIdleTimeout: net.ChromeH2KeepAlivePeriod`，nameserver_doh.go:55）。浏览器伪装由三部分组成：uTLS `HelloChrome_Auto` 指纹（:102）、chrome 头集（`common/utils/browser.go:162 applyMasqueradedHeaders`，UA 版本每进程随机）与 `X-Padding` 头 100–1000 base62（:236）。DNS 报文参数：另加 EDNS0 附加记录，padding 100–300 字节随机（:153）；仅 POST（`application/dns-message`，:228）；事务 ID 恒 0（`newReqID`，:124）。预算与守卫：单查询 5s deadline（:171）；DoH 服务器域名自解析守卫——解析自身命中即报错拒绝（:138-140，提示改用 IP 或 hosts）。

## 3. rs 实现

- **`crates/xray-proxy/src/dns.rs`**：`DnsResolver`（编译期解析 nameserver 地址与 hosts IP 校验，见下）、`Families`（v4/v6 请求族）、`query(domain, families)` 依次为：缓存查询、族交集（双 false 返回空）、hosts（Full 缺省，命中按族过滤；全滤空即硬空、不查服务器）、`sort_servers`（镜像 §2 sortClients，含 `servers[0]` 回落）、串行查询首非空胜；`lookup_for_ip(domain, prefer, fallback)` 为 dialer `LookupForIP` 语义。
- **`crates/xray-proxy/src/dns/wire.rs`**：最小 RFC 1035 编解码——A/AAAA 查询构造、压缩指针答案解析（非 A/AAAA 记录跳过，TTL 取命中记录最小值）、TCP 2 字节长度前缀、RCODE≠0 时返回 `None` 落下一服务器。
- **nameserver 地址**：`udp://host[:port]` / `tcp://host[:port]` / 裸 `host[:port]`（UDP），端口缺省 53；IPv6 须方括号；`localhost` / 其余 scheme 启动期拒绝；`fakedns` 拼写有效（端口忽略）。host 为域名时首查经系统解析并进程内缓存（§4）。
- **预算**：单次上游交换 8s（对齐 `app/dns/nameserver_udp.go` expire），超时/畸形应答按「该服务器无结果」落下一服务器。
- **缓存**：单实例域名索引表 `HashMap<String, CacheRow>`，每个域名行按请求族位掩码缓存 v4/v6 答案，命中以借用域名查表并复用条目，TTL = 命中记录最小值，hosts 结果 10s，TTL=0 与 `disableCache` 不缓存；过期读取即剔除。另有周期清扫任务（`spawn_sweeper`，`disableCache` 或无 nameserver 时不启动）：每 300s 剔除过期条目，并按需收缩哈希表容量。收缩分两支：缓存被清空且峰值 ≥512 时空表重建；缩水幅度同时超过绝对阈值 10240 与相对阈值（峰值的 65%，`CACHE_SHRINK_RATIO_THRESHOLD`）时按存活条目重建。
- **router**：`compile_domain_matcher` 共享 helper（routing 规则与 dns servers/hosts 复用；裸 pattern 缺省 routing=子串、hosts=精确；geosite 属性过滤保留拒绝）。
- **静态映射重叠**：XUN 的 `dns.hosts` 按精确名称（裸键或 `full:`）、`domain:` 后缀、`keyword:` 子串、`regexp:`、`geosite:` 的顺序选择首个命中。后缀或子串同类匹配时，较长的匹配串优先；同优先级按配置原键的 UTF-8 字节升序决定。只对选中的映射过滤地址族，结果为空时不再尝试其他映射。
- **`handler/direct.rs`**：`DialDomainStrategy::{Use, Force}`（prefer + fallback 族），拼写解析镜像 `infra/conf/freedom.go`（大小写不敏感、`targetStrategy` 非空优先、未知报同款文案）；`resolve_dial_target` 为 TCP/UDP 拨号共用——IP 字面量不走策略，无 DNS 模块时 Use 落系统拨号、Force 报错（`DNS client not initialized` 对齐 dialer.go:89）；拨号预算同时包住解析与连接；`pre_check_addresses` 在策略设置时走 DNS 模块（§2 预检 parity），解析错误不 block、照常拨号。
- **配置面**：`Config.dns`（`deny_unknown_fields`——`clientIp` / `disableFallback` / `tag` 等未知键解析期报错）、`NameServerConfig`（untagged：字符串 / 对象，对象 `deny_unknown_fields`）、`HostValue`（untagged：单值 / 列表，非 IP 值编译期拒绝）、`FreedomSettings.domainStrategy` / `targetStrategy`；`Config::compile()` 单点构建 `DnsResolver`（`GeoAssets` 同 routing 的 geoAssetDir），共享给全部 freedom 出站——无 freedom 出站时坏配置同样启动期失败。
- **DoH 上游**：`parse_nameserver_address` 四拼写 `https://` / `https+local://`（TLS）与 `h2c://` / `h2c+local://`（明文）——RFC 8484 URL `host[:port][/path]`，端口缺省 443，userinfo/fragment 响亮拒绝，裸 `?query` 补 h2 必需前导 `/`；`+local` 后缀接受但无效（rs 的 DNS 查询不经 dispatcher 路由，§4）。`NameserverTarget::Doh(DohEndpoint{host, authority, address, path, tls})`——host 为 SNI 与证书校验名，authority 保留配置原样（core `url.Host` 语义），address 复用 ServerAddress 域名一次性系统解析，path 无缺省 `/`。连接形态：per-server 单 HTTP/2 连接池（`Mutex<Option<SendRequest<Bytes>>>`：查询前建连，A/AAAA 并发交换复用同一连接，handle 失效清槽下轮重连）；TLS 走标准 TLS 客户端（内置 Mozilla roots、ALPN `h2`、IP SAN 覆盖 IP 字面量服务器），h2c 明文 prior-knowledge（core parity）。wire 与报文参数：RFC 8484 POST `application/dns-message`（复用 `wire::build_query`/`parse_response`，随机事务 ID 回显匹配，无 GET 对齐 core POST-only）；chrome 伪装头集（UA/sec-ch-ua 系/sec-fetch 系/dnt/accept-language/priority/cache-control/pragma，UA 版本固定 149）与 `X-Padding` 100–1000 base62 按 HPACK huffman 压缩收益修正长度（系数 ×1.2493702770780857，对齐 core `H2Base62Pad`）。预算：响应体 64KiB 上限；单交换 8s 预算。证书校验强制：不可信链拒绝并落下一服务器。

## 4. 与 xray-core 的行为差异

| 差异 | rs | core | 理由 |
|---|---|---|---|
| 旋钮位置 | freedom `settings.domainStrategy` / `targetStrategy` | `streamSettings.sockopt.domainStrategy`（freedom proto 级字段已 inert） | rs 不实现 sockopt；freedom 级键作为唯一旋钮，语义逐条按 dialer 路径取证 |
| queryStrategy 未知值 | 启动期响亮拒绝 | 宽松默认 USE_IP | 本仓配置面惯例：不静默忽略 |
| `queryStrategy: UseSys` | 拒绝（同上） | 合法（查询族保持调用方请求） | 未实现系统查询面 |
| hosts 域名值 | 编译期拒绝 | 重定向续查 | 域名重定向与解析环防御纠缠（core 依赖 `SkipDNSResolve`） |
| 缓存粒度 | resolver 单实例 | per-client recordCache | 键含请求族、语义等价；多服务器给不同答案时 rs 固定取首个非空服务器的结果 |
| nameserver 域名地址 | 首查系统解析一次，进程内缓存 | 每次 UDP/TCP dial 由系统解析 | nameserver 地址漂移极罕见；省每次查询的系统解析 |
| UDP 拨号族策略 | 保持配置策略 | UDP + freedom 场景 `GetDynamicStrategy` 按原始目标族动态调整 | 动态族选择范围外 |
| 域名匹配 | routing/dns 共用 `compile_domain_matcher`（geosite 属性过滤拒绝） | 各配置面独立解析 | 行为一致；避免两处漂移 |
| DoH `+local` 拼写 | `https+local://` 与 `https://` 同语义（全直连） | `+local` 免 dispatcher 路由（连接直达） | rs 的 DNS 查询本就不经 dispatcher 路由，`+local` 无独立语义，拼写兼容保留 |
| DoH uTLS 指纹 | 无（自研 TLS 栈） | `HelloChrome_Auto` | chrome 头集伪装保留；TLS 指纹属 xray-tls 范围 |
| DoH EDNS0 padding / clientIP ECS | 无 | EDNS0 padding 100–300 + clientIP ECS | 与 UDP/TCP 上游口径一致 |
| DoH self-resolve 守卫 | 无（nameserver 域名走系统解析，无环） | 自解析命中报错拒绝 | rs 不存在「用自己解析自己」的环路径 |
| DoH 单交换预算 | 8s | 5s（DoH 缺省 deadline） | 与 rs UDP/TCP 上游 8s 口径统一 |
| DoH h2 keepalive | 无（连接失效清槽、下轮重连兜底） | keepalive ping（`ChromeH2KeepAlivePeriod`） | 半开连接由下一次查询失败自愈 |
| DoH 事务 ID | 随机（回显匹配） | 恒 0 | RFC 8484 下两者语义等价 |
| DoH UA 版本 | 固定 149 | 每进程随机 | 固定值便于指纹与日志归因 |

## 5. 测试

行为钉子：

- `crates/xray-proxy/src/dns/wire/tests.rs`：RFC 1035 查询编码与答案解析（A/AAAA 往返、标签负例、CNAME 跳过、多记录最小 TTL、零答案哨兵、截断头/rdata/答案名、NXDOMAIN、事务 ID 不匹配、非 QR）。
- `crates/xray-proxy/src/dns/tests.rs`：hosts 先行与硬空、键 Full 缺省与 `domain:` 前缀、多值按族过滤、过滤优先排序、串行首非空、skipFallback 排除、空序列回落 `servers[0]`、NXDOMAIN 落下一服务器、缓存命中与分族键、disableCache、TTL=0 不缓存、过期剔除、queryStrategy 限族与硬空、`lookup_for_ip` 回退族重查、TCP 传输、地址拼写矩阵、schema 解析与未知键拒绝、hosts 非法值/空列表/空配置/未知 queryStrategy 启动期拒绝、DoH URL 拼写矩阵与拒绝、h2c 应答与单连接复用、失败落下一服务器、DoH 域名过滤优先、TLS 证书校验正反例（PKI fixture 取 `../xray-tls/tests/fixtures/pki/`）。
- `crates/xray-proxy/src/handler/direct.rs`：策略拼写全表、`targetStrategy` 优先。
- `crates/xray-proxy/src/dispatcher.rs`：`build_with_dns` 注入。
- `crates/xray-proxy/src/compile.rs`：坏 freedom 策略启动失败、dns 块构建与坏 nameserver 启动失败。
- 端到端测试当前 NOT-RUN（当前树无对应 e2e 与端口块）。
