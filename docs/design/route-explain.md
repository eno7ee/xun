# 选路决策解释 explain


## 1. 背景与现状

### 1.1 决策路径现状

- **决策单点**：`Dispatcher::route` 调用 `Router::route_with_dns`（`router/mod.rs`）。一次决策依次为：按序走规则表取首条命中（维度间 AND、维度内 pattern OR）、`IPIfNonMatch` 时二次走（解析后仅 IP 维度可新增命中，`has_ip_rules` 门控）、默认出站兜底；`IPOnDemand` 在行走中按需解析。balancer 命中再经 `Balancer::pick`（candidates 编译期定序，`Random`/`RoundRobin`）。
- **输入面**：`RoutingContext { inbound_tag, destination, source, network, sniffed_protocol, resolved_ips }`。嗅探命中以 `connect_tcp_routed` 的 route 视图进入（`routeOnly` 时拨号视图与路由视图分离）；`protocol` 维度吃 `sniffed_protocol` 前缀匹配。
- **规则维度**（`matches_rule`，短路求值序依次为 inbound tags、network、ports、source ports、domains、protocols、ips）。IP 字面量目标永不匹配 domain 维度（core 对齐）；domain 目标的 IP 维度需解析（策略决定时机）。
- **compile 单一入口**：路由目标、balancer 候选、嗅探门控、DNS 模块全部在 `Config::compile()` 校验；`CompiledConfig.dispatcher` 出厂即含 DNS handle 与 per-inbound 嗅探表——explain 从这里拿决策器，「诊断与启动的配置接受结果一致」天然成立。
- **domainStrategy**：`AsIs` / `IPIfNonMatch` / `IPOnDemand`（路由时解析时机；freedom 拨号时的 `domainStrategy` 属出站行为，不在解释范围）。

### 1.2 可解释性缺口

- 用户无法回答「这条连接为什么走了出站 X 而不是 Y」：首条命中规则没有可见性，维度级不命中原因（哪个维度拦下）完全不可观测。
- DNS 前提不可见：`IPIfNonMatch`/`IPOnDemand` 是否发生解析、解析到哪些 IP，只有 debug 级痕迹。
- 嗅探改写不可见：启用嗅探的入站上，路由视图域名可能被嗅探结果替换，静态分析配置无法预测。
- balancer 选择不可复现性未声明：`Random` 每次不同，静态推演出站必错。

## 2. 契约设计

### 2.1 命令形态与输入面

独立子命令 `xun explain`（与 run/validate/genkey/genconfig 并列，复用全局 `-c` 配置路径）：

| flag | 必填 | 语义 |
|---|---|---|
| `--to <host:port>` | ✅ | 目标；域名或 IPv4/IPv6 字面量 + 端口 |
| `--inbound <tag>` | – | 入站 tag；缺省取配置首个入站，未知 tag 报错并列出可用 tags |
| `--network <tcp\|udp>` | – | 默认 `tcp` |
| `--source <ip:port>` | – | 来源（sourcePort 维度；缺省视为未知，实际评估到该维度时判不命中并标注 assumption） |
| `--protocol <name>` | – | 假设嗅探到的协议（喂 `protocol` 维度）；**标注为假设** |
| `--sniff-domain <domain>` | – | 假设嗅探改写后的路由视图域名（`routeOnly` 语义：拨号视图仍是 `--to`）；**标注为假设** |
| `--resolve` | – | 允许在规则需要且已配置解析器时调用 DnsResolver，可能发起网络查询；**缺省 no-resolve**（纯假设模式，无副作用） |
| `--json` | – | 机器可读输出；缺省人类可读文本 |

嗅探前提的诚实处理：入站启用了嗅探而用户未给 `--protocol`/`--sniff-domain` 时，输出明确标注「假设无嗅探命中」——运行中的服务器可能嗅探改写后走出站 Y，本地静态解释只对「无命中」前提负责。

### 2.2 决策复用：轨迹化单一决策代码

- **不复制决策逻辑**：`Router::route_with_dns` 的行走扩展为可携带 `Option<&mut RouteTrace>`——生产路径传 `None`（除一次分支判空外零成本），explain 传 `Some` 收集轨迹。`matches_rule` 返回值从 `bool` 改为小型评估结果（命中 + 短路时的首个未命中维度），生产调用侧忽略维度细节。**同一行走、同一语义**，杜绝 explain 与运行时漂移。
- **入口**：`Dispatcher` 公共 `explain_route`：从 explain 输入构造 `RoutingContext`，按 `--resolve` 决定传入 `dns: Option<&DnsResolver>`，产出结构化 `RouteExplanation`（规则逐条 verdict、DNS 前提、balancer 展开、最终出站、确定性标注）。bin 层只做格式化（text/JSON），不含决策逻辑。
- **运行实例入口**：`ProxyServer::explain_route` 把同一决策器暴露给运行中的实例——先 `Arc::clone` 再释放读锁（解释行走含 DNS 解析，不跨 `.await` 持锁），`init()` 之前与未知 tag 同一错误（列出 `<none>`/可用 tags）。等价钉子：`init` 后实例的答案与“重新 compile 的副本”逐字段一致（JSON 比较，`server.rs` 测试）——副本与实例在配置热更新落地前天然一致，钉子把等价升格为契约。
- 出站表内 `OutboundRef` 变体（freedom/vless/reality/dns/blackhole）在结论中显示出站类型，帮助定位配置段。这是 explain 家族（`OutboundRef::family_name`），不是配置的 `protocol` 词汇：REALITY 配置写 `protocol:"vless"` + `security:"reality"`，explain 按其子类单列 `reality`。

### 2.3 确定性与假设标注（certainty）

| 前提 | `--resolve` | `--no-resolve`（默认） |
|---|---|---|
| DNS 解析 | 真实查询；成功 → 前提确定（列出 IPs）；失败/空 → 标注失败原因 | 不解析；涉及 IP 维度 × 域名目标时标注「基于假设：域名未解析（IP 规则按空集评估）」 |
| 嗅探 | – | `--protocol`/`--sniff-domain` 显式假设（标注）；未给且入站启用嗅探 → 标注「假设无嗅探命中」 |
| balancer | – | `Random`：不 pick，列候选并标注「不可复现，运行期任选其一」；`RoundRobin`：给出 fresh-instance 首 pick（index 0）并标注「运行实例的轮转游标可能已前进，此处为首次选择」 |
| `AsIs` 策略 | – | 无解析前提，规则只走一遍；其他假设仍影响确定性 |

整体 `certainty: definitive | assumption`：任一前提为假设即整体 assumption，notes 列出全部假设项。`--resolve` 下，无需解析时省略 `dns.resolved`，`dns.error` 为 `null`；需要解析但未配置解析器时也省略地址，错误为 `resolver_not_configured`。解析后没有匹配地址时地址列表为空；若查询出现失败且未取得可用地址，错误为 `lookup_failed`。

### 2.4 输出面

- **文本**（默认）：依次为输入回显、前提区（domainStrategy、DNS 模式与结果、嗅探假设）、规则轨迹表（序号、规则摘要、verdict、首个未命中维度）、结论（出站 tag + 类型；经 balancer 时展开 name/strategy/候选/pick）、notes。
- **`--json` 固定 schema**（serde 序列化，字段增删属破坏性变更）。除下方 schema 外，每条 rule 另带两个加法字段——`summary`（规则的原始 pattern 摘要，文本与 JSON 同源渲染）与 `evaluated`（行走是否评估过该规则；二遍行走命中后尾随规则保留一遍 verdict）。`dns.resolved` 与 `assumed_protocol`/`assumed_domain` 为条件存在字段（无值时省略键）：

```json
{
  "input": { "inbound": "...", "to": "host:port", "network": "tcp",
             "source": null, "protocol": null, "sniff_domain": null },
  "premises": {
    "domain_strategy": "AsIs",
    "dns": { "mode": "resolve|no-resolve", "resolved": ["1.2.3.4"], "error": null },
    "sniffing": { "enabled": true, "dest_override": ["tls"], "route_only": false,
                  "assumed_protocol": null, "assumed_domain": null,
                  "assumed_no_hit": true }
  },
  "rules": [
    { "index": 0, "target": "out-tag|balancer:NAME", "matched": false,
      "first_miss_dimension": "domains", "dimensions": ["inboundTag", "domain"] }
  ],
  "decision": { "outbound": "direct", "outbound_type": "freedom",
                "balancer": { "name": "lb", "strategy": "random",
                              "candidates": ["a", "b"], "picked": null,
                              "reproducible": false } },
  "certainty": "definitive",
  "notes": []
}
```

- **无密钥**：schema 与文本输出只含 tag、host/ip、端口、规则 pattern、策略枚举；UUID、私钥、ShortId、密码、api token 无输出路径，测试断言锁定。
- 规则摘要文本形式：非空维度 `key=value` 列表（`inboundTag=[in-a] domain=[domain:example.com] port=[443]`），JSON 里 `dimensions` 存维度名清单；`summary` 字段与文本同源（维度 pattern -> target）。

### 2.5 与真实选路对照（验收路径）

e2e：配置覆盖全维度规则（inbound/network/port/sourcePort/domain/ip/protocol + balancer），真实起服后用实际连接观测决策（黑洞 vs echo 分流可外部观测），对相同输入跑 explain 断言出站一致；`--resolve` 模式下解释前提与真实连接共 resolver。模拟与真实选路「同输入同状态对照」由此成立。

## 3. 验收判据

- 决策轨迹：`crates/xray-proxy/src/dispatcher.rs` 单测——行走轨迹与短路（命中停走、尾随规则保留一遍 verdict）、逐规则首未命中维度、二遍行走与静态 hosts 解析（`--resolve` 命中 CIDR / no-resolve 空集假设）、IP 字面量 definitive、balancer 双策略标注、未知 inbound tag 报错列出可用 tags、假设协议喂 protocol 维度。
- 输出面：`crates/xray-bin/src/explain.rs` 单测——文本渲染分段顺序与 verdict 形状、`--json` schema 键集合锁定（含条件存在字段语义）、无密钥词汇断言、balancer 分段渲染。
- 对照 e2e 当前 NOT-RUN（当前树无对应入口）。
- 已知边界：certainty 按前提聚合而非结果级——no-resolve 下只要存在可受解析影响的维度即标注 assumption（保守方向）；`--resolve` 的静态 hosts 不发起网络查询，真实上行查询场景的对照归 soak 长跑。

## 4. 非目标与范围控制

- 不查询运行中进程（无远程 API 对接；暂不承诺远程管理）——explain 只解释「给定配置 + 给定输入」，不是运行实例的探针。嵌入方若持有实例本身，可在进程内经 `ProxyServer::explain_route`解释运行实例；跨进程查询仍非目标。
- 不做载荷嗅探：无 payload，嗅探只能显式假设；不做防火墙/环境探测。
- 不改运行时行为与决策语义：trace 是观察窗口，不是第二实现；生产路径传 `None`，零行为变化。
- 解释终点是出站 tag 选中：出站内部行为（freedom FinalRule、REALITY 握手、拨号策略）不在解释范围。
- Prometheus/OTel、配置修改建议、自动修复非目标；`--json` schema 演进按破坏性变更管理。

## 5. 决策点

| # | 事项 | 决策 |
|---|---|---|
| 1 | 轨迹粒度 | 逐规则 verdict + 首个未命中维度；轨迹化内嵌单一决策代码（生产传 None），不复制逻辑 |
| 2 | DNS 默认模式 | 默认 no-resolve（纯假设、无副作用），`--resolve` 显式开启并在输出声明副作用 |
| 3 | 嗅探假设 | `--protocol`/`--sniff-domain` 显式假设输入；未给且入站启用嗅探 → 标注「假设无嗅探命中」 |
| 4 | balancer | `Random` 不 pick（列候选 + 不可复现标注）；`RoundRobin` 给 fresh-instance 首 pick + 运行期游标提示 |
| 5 | 输出 | 默认人类文本 + `--json` 固定 schema（§2.4）；无密钥字段，测试锁定 |
| 6 | 未知输入 | 未知 inbound tag 报错并列出可用 tags；`--to` 解析失败按用法错误退出 |
