# 故障阶段契约与诊断日志


## 1. 背景与动机

### 1.1 埋点基线

- `crates/xray-proxy` 的 tracing 调用绝大多数是 format! 文本拼接；使用结构化字段的仅 mux/XUDP 子系统（`session = id`、`destination = %dest`、`len`、`live`），无统一字段名，无请求关联 ID。
- **关键错误几乎全部终止于单点**：`server.rs` 的 `debug!("Connection error: {e}")` 是所有 handler 错误（握手、路由、拨号、中继）的汇聚出口，debug 级在生产 `--log-level info` 下完全不可见，且阶段信息在错误上抛时已丢失。
- 各阶段缺口：dns 失败路径近乎无服务端痕迹（`dns.rs` 日志全 debug 级、`dns_outbound.rs` 无日志）；dial 有成功无失败（超时/拒绝零日志）；route 无成功决策记录（黑洞有 info、正常命中无）；config 编译校验零日志（misconfig 只靠 bin 层返回错误）；`handler/tls.rs`、`handler/udp_datagram.rs` 零日志。
- 限额拒绝（per-inbound 连接上限）仅 debug 级——容量与滥用事件不可观测。
- 重复埋点：同一连接事件最多 3 条日志两种前缀（`server.rs` debug + `reality.rs` debug/info）。

### 1.2 统计语义基线

- 流量字节计数走单一漏斗 `handler/traffic.rs::attribute`，TCP relay 完成时一次性累加（连接结束语义）；回落路径只记 inbound（认证前无出站归因，既有产品决策）。
- **粒度**：TCP 连接是唯一被计数的粒度；mux 逻辑流与 UDP 会话完全无计数（无混用风险，但 mux/UDP 流量在 stats 面不可见）。「计数点留在协议中继层，UDP/mux 与认证前回落不计数」的完整阐述见本文 §3。
- online 表：per-user IP 引用计数，gauge 为绝对值 store（去重 IP 数），`OnlineGuard` RAII 配对完整；loopback 特例（建表、gauge 恒 0）。
- 重置语义：`get_and_reset`/`query(reset=1)` 为读后置零并保留 cell（不删除）；gauge cell 可被 reset 清零，在下次 connect/disconnect 事件时被绝对值重新同步（自愈窗口内与 `online_count()` 读数不一致）。
- 两套口径：`ServerStatsCounters`（进程本地健康快照，`/status` 暴露 `connections`；`bytes_up/bytes_down` 写 API 在生产路径无调用者，恒 0）与 `StatsRegistry`（xray 兼容命名计数器 + online 表；`/status` 的 `statistics` 只汇总已结算的 inbound 维度计数）。两套口径的系统阐述只存在于 rustdoc，本文 §3 是设计文档。

### 1.3 敏感数据基线

- 无密钥、UUID、ShortId、api token、认证数据、报文载荷进入日志（`vision/codec.rs` 从缓冲剥离 UUID 字节但不落日志）。
- 高频输出的元数据：目标地址/域名、SNI、来源 IP、unix socket 路径。属诊断必需，但默认级别须显式决策（§2.5）。

### 1.4 设计与运行时的贴合

- **route 的 no-route 分支运行时不可达**：compile 阶段校验全部路由目标，且首个 outbound 恒为默认路由，`resolve()` 的 no-route / unknown-outbound 分支仅存于防御性代码；route 场景的注入以 blackhole 出站表达（仅匹配目标被终结，即 route 生效的可观测证据）。
- **失败连接不产生 traffic 计数**：漏斗仅在 relay 完成时归账，dial 失败的连接不写任何流量计数器——计数器空集是合法状态（与 §3.1 计数时点表一致）。
- **dns 失败埋点为升级而非新增**：`dns.rs` 末尾聚合点以 warn 级输出并附 `stage`/`error_class` 字段。
- **埋点必须在错误类型转换前完成**（`inspect_err`）：错误经 `map_err` 转为字符串载荷变体后会丢失 `io::ErrorKind` 归类依据；原始错误保留后归类才精确。

## 2. 契约设计

### 2.1 阶段闭集（8 值）

| 阶段 | 覆盖范围 | 代表路径 |
|---|---|---|
| `config` | 配置解析、编译校验、启动失败 | `compile.rs`、`Config::validate` |
| `listener-limit` | bind/listen、accept 循环、per-inbound 连接上限 | `server.rs` accept 路径、`admit_connection` |
| `handshake-fallback` | 传输升级（TLS/WS/HTTPUpgrade/XHTTP）、VLESS/REALITY 握手、回落 demux | `handler/tls.rs`、`reality.rs`、`fallback_demux.rs` |
| `dns` | 解析器、DoH、FakeDNS、DNS 出站 | `dns.rs`、`sniff.rs` 反查、`dns_outbound.rs` |
| `route` | 规则匹配、balancer 选择、黑洞 | `dispatcher.rs` |
| `dial` | 出站拨号（freedom/VLESS/REALITY 出站）、拨号超时 | `direct.rs`、`vless_outbound.rs`、`reality/outbound.rs` |
| `relay` | 双向中继、mux 逻辑流、UDP 会话 | `session.rs`、`mux_*`、`udp_datagram.rs`、`xudp*` |
| `shutdown` | 停机序列、排空、端口释放 | `server.rs` 停机路径 |

### 2.2 错误类别闭集（8 值）

- `refused`（连接被拒）
- `timeout`
- `unreachable`（网络不可达）
- `tls-auth`（TLS/REALITY 认证失败）
- `dns-fail`
- `no-route`（无匹配规则或无默认出站）
- `limit`（限额拒绝）
- `internal`（其余与意外）

### 2.3 归类机制：埋点声明 stage、归类函数推导 error_class

- **stage 不进错误类型**：阶段是埋点位置的静态上下文，由各日志点显式声明（`stage = "dial"`）；错误值在传播中不携带阶段，避免侵入全部协议错误类型与函数签名（范围控制：改造全部错误携带 stage 需动所有层签名，收益不成比例）。
- **error_class 由错误值推导**：归类函数（挂 `error.rs`）对 `ProxyError`、`LayerError`、`TransportError` 变体与 `io::ErrorKind` 做 **exhaustive match**——新增错误变体时编译报错；`io::ErrorKind` 分支按 kind 归类（`ConnectionRefused`→refused、`TimedOut`/`WouldBlock`+超时上下文→timeout 等），`String` 载荷变体按既有变体语义归类，不可判定落 `internal`。
- 字段规格（tracing 结构化字段，沿用 mux 子系统的 `key = value` 形态）：
  - `stage`（必填，阶段枚举的 kebab-case 名）；
  - `error_class`（错误日志必填）；
  - `inbound` / `outbound`（tag，可得时）；
  - `peer`（来源地址）、`dest`（目标地址）、`sni`（握手阶段可得时）；
  - `session`（mux 逻辑流/UDP 会话 ID）、`user`（VLESS email，可得时）；
  - 粒度标记仅在 mux/UDP 专属日志点出现（`session` 字段本身即粒度标记，不新增冗余字段）。

### 2.4 级别策略

| 事件 | 级别 | 理由 |
|---|---|---|
| 握手失败（对端引起：垃圾数据、扫描探测、认证失败） | debug | 高频、非故障；降噪 |
| 传输升级失败 | debug | 同上 |
| dial 失败（上游拒绝/超时/不可达） | warn | 基础设施信号 |
| dns 解析失败 | warn | 服务端可见的解析失败 |
| route 无匹配且无默认出站 | warn | 防静默黑洞 |
| per-inbound 限额拒绝 | warn | 容量/滥用事件 |
| 停机强制断开 | warn | 按停机序列阶段枚举输出 |
| 成功路径（listen/relay 开始结束/拨号成功） | 维持现状 | 不全面翻新文本日志 |

### 2.5 隐私策略

- 永不输出（测试锁定）：密钥材料、UUID、ShortId、api token、认证数据、报文载荷。
- 默认输出：目标地址/域名、来源地址、SNI、unix socket 路径——诊断必需元数据；收紧为可配置脱敏属后置项（与采样/保留策略后置同口径）。

## 3. 统计语义锁定

### 3.1 计数时点表

| 计数器 | 类型 | 计数时点 | 重置 |
|---|---|---|---|
| `inbound>>>TAG>>>traffic>>>uplink/downlink` | 累计 | TCP relay 完成时一次性（含回落路径，回落只记 inbound） | 置零保留 cell |
| `outbound>>>TAG>>>traffic>>>uplink/downlink` | 累计 | 同上（认证后、有出站归因时） | 同上 |
| `user>>>EMAIL>>>traffic>>>uplink/downlink` | 累计 | 同上（仅 VLESS 认证成功且配置 email） | 同上 |
| `user>>>EMAIL>>>online` | gauge | 绝对值 store（去重 IP 数），`OnlineGuard` RAII 配对 | 可被 reset 清零，下次事件自愈（已知边界） |
| `shutdown>>>forced_closes` | 累计 | 停机 drain 超期/零预算时 | 同普通 cell |
| `/status` `statistics.uplink_bytes/downlink_bytes` | 聚合 | 汇总 `StatsRegistry` 的 `inbound>>>...` 计数（中继完成时入账，活动中继不计，outbound/user 不重复累计） | 不重置 |
| `ServerStatsCounters`（connections_total/active、bytes_up/down） | 进程本地 | accept 路径 +/−；`connections` 经 `/status` 暴露；`bytes_up/down` 生产路径恒 0（写 API 无调用者，保留不删） | 不重置 |

### 3.2 三粒度语义（禁止跨粒度归因）

- TCP 连接：唯一计数粒度（漏斗记账）。
- mux 逻辑流：**不计数**（连同宿主连接，`Command::Mux` 分支无归因）——mux 流量在 stats 面不可见是约定语义，不是缺口；新增 mux 计数器以实际消费者为前提。
- UDP 会话：**不计数**（dokodemo inlet、SOCKS ASSOCIATE、VLESS UDP 关联均无 stats 引用）——同上。

## 4. 验收判据

| 判据 | 复现 |
|---|---|
| 阶段/类别闭集拼写锁定、全层归类完备（exhaustive match，新增变体编译报错；`_ =>` 兜底禁用） | `crates/xray-proxy/src/error.rs` 单测 |
| dial 等关键错误埋点带 `stage`/`error_class` 字段；无密钥/token/载荷 | 日志字段断言单测（`crates/xray-proxy/src/dispatcher.rs` 等） |
| 统计语义锁定：回落归因只写 inbound、mux 隧道与 UDP 会话不产生命名计数器、reset 置零保留 cell、gauge reset 自愈边界 | `crates/xray-proxy/src/handler/traffic.rs`、`stats/`、`api.rs` 测试 |
| 注入矩阵：config（坏配置拒启）、listener-limit（端口占用/上限）、handshake-fallback（垃圾握手）、dns（不可达 DNS）、route（黑洞出站）、dial（拒绝端口）、relay（上游中断）、shutdown（复用停机矩阵）；stats 标签基数有界 | 注入矩阵 e2e 当前 NOT-RUN（当前树无对应入口） |

已知边界：「观测出口运行期失效不影响代理路径」暂无注入机制（API listener 失效仅能在配置层面验证）；注入矩阵依赖 unix 进程语义，Windows 无对等矩阵（与 e2e 整体环境约束一致）。

## 5. 非目标与范围控制

- 不全面翻新既有文本日志为结构化字段（纯形式改造无行为收益）；只改造 §1.1 列出的关键错误路径与新增埋点。
- Prometheus/OTel、指标后端与暴露方式非目标（无消费方）；采样/保留策略后置。
- 不新增 mux/UDP 计数器（无消费者）；不改计数时点（漏斗决策维持）；不动协议与回落行为。
- 远程管理、配置热更新、请求关联 ID/trace-id 属后续范围。

## 6. 决策点

| # | 事项 | 决策 |
|---|---|---|
| 1 | 阶段/类别闭集 | 8 阶段 + 8 类别（§2.1/§2.2） |
| 2 | 归类机制 | 归类函数 + exhaustive match（stage 由埋点声明，不进错误类型） |
| 3 | 级别策略 | §2.4 表：对端引起 debug、基础设施 warn、限额拒绝 warn |
| 4 | 隐私 | 密钥/token/UUID/载荷永不输出；目标/来源/SNI 默认输出 |
| 5 | 统计语义 | 现状锁定：UDP/mux 不计数是约定语义非缺口；`bytes_up/down` 死路径保留不删 |
| 6 | gauge reset 边界 | reset 清零后下次事件自愈，已知语义 |
