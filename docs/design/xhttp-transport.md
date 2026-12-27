# XHTTP 传输（splithttp）设计文档

> 行为对齐目标：xray-core v26.10.17（`xray-core-src/transport/internet/splithttp/`，tag `v26.10.17` / commit `92ccc93`）；本文 file:line 引用以该版本为准。互通二进制 pin 为 v26.11.9（`xray-core-bin/xray`）。本文只做架构与范围设计。

## 1. 背景与目标

### 1.1 背景

XUN 传输面为 TCP / WebSocket / HTTPUpgrade，覆盖「直连」与「过 CDN 的升级形状」两类场景。XHTTP 是 xray-core 当前主推的 HTTP 承载传输（上游内部名 `splithttp`）：把代理连接拆装为普通 HTTP 请求/响应，无需升级握手即可穿过 CDN 与标准 Web 服务器，并提供上下行分离等抗流量分析形态。与 xray-core 生态对比，这是当前数据面用途差距最大的一项（上游默认推荐 `vless+xhttp+reality`）。

### 1.2 目标

- `streamSettings.network = "xhttp"` 入站/出站数据面贯通，配置面 `xhttpSettings` 对照 xray-core 字段子集；
- 三种模式（packet-up / stream-up / stream-one）客户端与服务端双向可用，`mode` 缺省与 `auto` 裁决规则照搬上游（dialer.go:332-341）；
- REALITY 叠加为主路径（上游 `decideHTTPVersion` 对 REALITY 恒选 h2，dialer.go:82-85），兼容 security=tls 与无 TLS；
- 以与 pinned 互通二进制 v26.11.9 的双向 interop 为完成定义（rs 客户端 → core 服务端、core 客户端 → rs 服务端，覆盖 REALITY+xhttp 主路径）。

### 1.3 非目标

- **h3/QUIC**：上游 `httpVersion == "3"` 走 QUIC（dialer.go:106-108）；配置 `alpn=["h3"]` 启动期响亮报错；
- **XUDP / Vision over XHTTP**：plain VLESS 的 UDP 命令（`Command::Udp`）在 xhttp 上可用（见 §4「UDP over xhttp」行；互通 e2e 当前 NOT-RUN）；XUDP 666 帧流与 Vision flow 不做。Vision+xhttp 上游同样不支持——论证与上游源码出处见 §4「Vision flow over xhttp」行；XUDP 需 mux.cool 承载：上游给 splithttp 入站设 `AllowedNetwork=UDP`（app/proxyman/inbound/inbound.go:177-179）只为放行 muxcool 的 UDP 类请求，该键的语义是 muxcool 服务端控制（common/session/context.go:25）；mux+xhttp 在本仓是启动期拒绝的组合（§3.3）；
- **browser dialer**（浏览器拨号伪装，dialer.go 的 BrowserDialerClient 分支）；
- **tcpmask/udpmask** 等 v26.10.17 外壳功能；
- **mux.cool over xhttp**：出站侧不做（mux 只接在 REALITY 出站上，§3.3）；入站侧按上游设 UDP-only 闸（§3.3）；
- **标准 TLS（`security: tls`）**：不在本设计范围——客户端验证与服务端终结均覆盖 tcp/ws/httpupgrade/xhttp（落地形态见 §4.1）。

## 2. wire 形态（对齐 xray-core v26.10.17）

### 2.1 请求 URL 与元数据布局

```text
{https|http}://{host}/{path}/{session}/{seq}?{query}

host 填充顺序（dialer.go:310-319）: xhttpSettings.host → tls/reality serverName → dest 地址
path 归一化（config.go:20-36）: 强制前导 `/` 与尾随 `/`；path 中 `?` 后为固定 query（config.go:38-54）
session: 每代理连接一个 UUIDv4 字符串（dialer.go:343-346；stream-one 无 session）
seq: 仅 packet-up 使用，从 0 递增
placement 默认 session=path、seq=path、uplinkData=body（config.go:215-233）；
  query/header/cookie 变体首版缓做（§4）
```

### 2.2 模式与 HTTP 版本决策（必须照搬，否则与 core 客户端行为分叉）

```text
mode 裁决（dialer.go:332-341）:
  显式 packet-up / stream-up / stream-one → 照用
  "" 或 auto → REALITY ?（downloadSettings ? stream-up : stream-one）: packet-up

HTTP 版本（dialer.go:82-96）:
  REALITY            → h2（恒定）
  无 TLS             → h1.1
  alpn 恰为 http/1.1 → h1.1
  alpn 含 h3         → h3（本仓非目标，报错）
  其余               → h2
```

### 2.3 三种模式的数据面

| 模式 | 上行（客户端→服务端） | 下行（服务端→客户端） | 服务端语义（hub.go） |
|------|----------------------|----------------------|---------------------|
| packet-up | 多个短命 POST，body 整包，seq 递增；h1 下走原始 socket 连接池整包序列化+重试（client.go:122-176） | 1 条 GET 长响应 | POST 带 seq：payload 入 session 的 uploadQueue 按 seq 排序（hub.go:326-341）；超 scMaxEachPostBytes → 413（hub.go:320-324） |
| stream-up | 1 条流式 POST（无 seq），body 持续写 | 1 条 GET 长响应 | POST 无 seq：body reader 推入 uploadQueue（hub.go:204-238），push 冲突 → 409；按 scStreamUpServerSecs 间隔向响应写 X 填充心跳（hub.go:219-231） |
| stream-one | 1 条请求双向全双工 | 同一条响应 | GET/POST 无 session：裸 reader/writer 直连（hub.go:349-389） |

下行 GET 响应头（hub.go:357-369）: `X-Accel-Buffering: no`、`Cache-Control: no-store`、（未配 noSSEHeader 时）`Content-Type: text/event-stream`，随后 Flush。注意 h1 下 SSE 是中段设备防缓冲的**形状**，数据本体是裸字节流。

上行流式请求默认带 `Content-Type: application/grpc`（伪装，未配 noGRPCHeader；config.go:326-328）。

### 2.4 xPadding（必做项）

- 客户端每个请求、服务端每个响应都生成 `[xPaddingBytes.from, to]` 随机长度填充；缺省形态写入 query-in-header（key=`x_padding`，置于 `Referer` 头，config.go:314-321 / 368-375）；
- **v26.10.17 服务端对空 padding 或越界 padding 返回 400**（hub.go:142-149；`IsPaddingValid` 空 → false，xpadding.go:307-319）——padding 不是可选项，rs 客户端必须实现，rs 服务端必须校验；
- 缺省 `xPaddingBytes` 数值范围为 {100, 1000}；
- obfs 变体（xPaddingObfsMode/placement/method）缓做（§4）。

### 2.5 服务端会话与状态机

- 请求先过 host 白名单、path 前缀 → 404（hub.go:97-107）；CORS 响应头 + OPTIONS 预检 → 200（config.go:99-130，hub.go:129-132）；
- session 表按 UUID 建立，会话相位是单一枚举（未连 / 已连 / 已终结），不做「布尔标志 + 第二张表」：GET 到达即视为会话齐活（`isFullyConnected`），连接结束即删（hub.go:350-355）；惰性回收；
- uploadQueue 是按 seq 重整的有序队列，允许有限失序缓冲（scMaxBufferedPosts 缺省 30，config.go:162-168）；
- 不支持的方法 → 405（hub.go:400-402）；mode 与请求形状不符 → 400（hub.go:154-157、199-203、241-245）；seq 不可解析 → 400（客户端路径错误，非服务端错误）。

**行为差异：GET 结束后的迟到上传。** 上游在 GET 结束时删会话（`defer h.sessions.Delete`，hub.go:354），随后的上传走 `upsertSession` 重建一个无人读取的队列并回 200（hub.go:56-94、348）：客户端把该 seq 记为已送达而不再重传，载荷实际丢失。rs 改为在会话终结后留墓碑（TTL 与未连会话的 30s 回收一致），墓碑期内的上传 → 409（与 stream-up 推冲突同码，hub.go:214），新的下载 GET 清除墓碑（客户端重建会话）。理由：会话已终结时 200 是对客户端的失信，409 让失败可见。代价：与上游在会话终结瞬间存在差异——上游客户端此时收到 409 而非 200（该会话本就要终止）。

### 2.6 downloadSettings 上下行分离

- `xhttpSettings.downloadSettings` 是一份独立 streamSettings（可不同地址/host/tls/reality/alpn/path），仅客户端消费：下行走它拨号（dialer.go:353-396）；服务端无感知；
- 拆分部署的 POST 与 GET 须落同一服务端实例：会话表 per-inbound（hub.go:39-77），跨实例无法会话聚合；
- 这是 packet-up/stream-up 模式下「上下行走不同链路」抗分析能力的基础，列入必做（配置解析 + 客户端双拨号）；stream-one 与它互斥（auto 裁决已体现）。rs 下行连接 security：plain VLESS 与 REALITY 两条出站均支持 none/tls；REALITY 出站另有 reality（自带握手）。

## 3. 架构设计

### 3.1 crate 归属与模块划分

未引入新 crate（同 Vision 先例）。HTTP 语义（编解码/路由/会话/padding）归 `xray-transport`，配置面与出站编排归 `xray-proxy`：

```text
xray-transport/
├── http_head.rs        # H1 头解析权威，直接复用
└── xhttp/              # 子目录模块（体量大于单文件，沿 stats/ 先例）
    ├── mod.rs          # 配置结构（对照 config.proto 字段子集）与归一化逻辑
    ├── padding.rs      # xPadding 生成/提取/校验（对照 xpadding.go）
    ├── h1.rs           # H1 最小编解码：整包请求序列化、消息体分帧解码（chunked/Content-Length/EOF）、响应惰性读取、连接池（对照 h1_conn.go/client.go）
    ├── h2help.rs       # h2 crate 适配器
    ├── queue.rs        # uploadQueue 有序重组（对照 upload_queue.go）
    ├── client.rs       # 拨号器：模式裁决、GET 下行、三种上行、downloadSettings 双拨号
    ├── pool.rs         # stream-one 会话连接池：h2 SendRequest 句柄跨会话复用（对照上游 http.Transport 连接池）
    └── server.rs       # hub：host/path/padding 校验、session 表、uploadQueue、GET 下载、CORS

xray-proxy/
├── config/stream.rs    # streamSettings.network="xhttp" + xhttpSettings 反序列化（对照 wsSettings 模式）
├── handler/vless_outbound.rs   # network=xhttp 出站分支 + validate_transport 校验
└── server.rs           # 入站 accept 后按 network 分支（在 TLS/REALITY 流之上进 HTTP 服务）
```

### 3.2 HTTP 版本与依赖决策

- **h2**：workspace 已有 `h2` crate（控制面 gRPC StatsService 在用，含 client/server 两侧先例），数据面复用该依赖，不新增；REALITY 下 HTTP 恒 h2，h2 是主路径硬依赖；
- **h2 流控窗口**：两端 Builder 显式设 1 MiB/流、4 MiB/连接（合法 SETTINGS，互通不受影响）。缺省 64 KiB 会让真实 RTT 路径的单流吞吐压到 `window / RTT`（loopback 测不出）；测量口径见 `crates/xray-bin/tests/xhttp_interop.rs` 的 `xhttp_throughput_10mib_delayed`；
- **stream-one 会话池**：REALITY 下 auto 形态为 stream-one 且无 downloadSettings，每会话各自拨号意味着每次 TCP+REALITY+h2 握手。`xhttp/pool.rs` 的 `XhttpStreamPool` 在出站生命周期内保留有界（8 条、60s 惰性 TTL）的健康 h2 连接，stream-one 请求在其上复用，恢复上游 `http.Transport` 的连接池形状。wire 行为不变：每会话仍是一条完整 stream-one 请求，服务端逐流独立处理（h2 多路复用使受阻会话不阻塞其他会话）。启用条件：REALITY 出站 `xhttp && download 无 && mode.resolve(true,false)==StreamOne`（auto 的 REALITY 默认路径）；plain VLESS 为 `h2 && download 无 && mode.resolve(false,false)==StreamOne`（TLS 下显式 stream-one）。packet-up / stream-up / downloadSettings 的会话 GET/POST 配对仍逐会话拨号，不在池覆盖范围内。测量口径：`xhttp_memory_held_connections`（每连接 RSS）、`xhttp_throughput_512mib`（吞吐不回退）、`xhttp_establish_latency`（会话 1 冷拨 vs 会话 2..N 池内复用的建连延迟）；
- **packet-up 上行零拷贝**：batch loop 以 `Bytes` 分片直传 POST 体（`BatchSink::post_pieces`），POST 边界用 `split_to` 切分，不再整块复制排队缓冲；分片在 h2 流控窗口许可下逐片发出；
- **h1**：复用自研 `http_head.rs` 的头解析，新增最小 body 编解码与连接池（对照 h1_conn.go），不引入 hyper/reqwest；h1 仅服务无 TLS 与 alpn=http/1.1 场景（本地/自管反代），过 CDN 主路径为 h2；TLS 下协商/配置为 http/1.1 的连接同样走 h1；

### 3.3 与既有约束的接线

| 既有约束 | XHTTP 下的行为 |
|---------|---------------|
| Vision flow | 互斥，启动期拒绝（既有「flow 仅限 tcp+reality」校验自然覆盖） |
| mux.cool | 出站 xhttp 启动期拒绝（mux 只接在 REALITY 出站上）。**这是 rs 自有的限制，不是上游规则**：上游客户端侧不限传输（`app/proxyman/outbound/handler.go:120-166` 启用 mux 时无网络/安全条件），上游的形状是“xhttp 上的 muxcool server”——splithttp 入站把 mux 闸在 UDP 目标（`app/proxyman/inbound/inbound.go:177-179` 设 `AllowedNetwork=UDP`，`common/mux/server.go:189-193` 不符即拒）。rs 入站侧与上游一致（UDP-only 闸）；出站侧的 mux+xhttp 待评估。拒绝路径当前 NOT-RUN（无启动期 e2e） |
| mux 帧的传输级网络闸 | 上游对**每个** splithttp 入站（含 REALITY+splithttp）设 `AllowedNetwork=UDP`，故 xhttp 上的 mux 隧道只承载 UDP 目标会话，TCP 目标拆整条隧道。rs 与上游一致：传输级上限经 `SessionContext.mux_network_limit` 传入，与账户级上限（Vision 隧道只走 UDP）取交集 |
| REALITY 叠加 | 允许且为主路径；REALITY 服务端临时证书 ALPN 协商回显 h2（chrome 指纹含 h2，xray-tls builder 有 alpn 构建先例）。互通时 REALITY 的 `dest` 须为真实 TLS 服务器（上游证书窃取要求）；rs 服务端非 `strict_target_handshake` 模式不要求此点——与 xray-core 的行为差异 |
| 回落分流 | xhttp 入站不参与 REALITY fallbacks 分流（回落仅在 REALITY 握手层，语义不变） |
| accept 超时体系 | xhttp 入站首请求头读取纳入既有握手/空闲超时体系 |

## 4. 范围裁剪

范围裁剪表按**是否值得做**分档：「必做」= wire 必需或成本极低；「有条件」= 有具体触发场景时做；「不做」= 收益与成本不成比例，或上游同样不支持。

| 项 | 处置 | 理由 / 触发条件 |
|----|------|----------------|
| 三模式 + auto 裁决、h1+h2、xPadding 缺省形态、downloadSettings、CORS/OPTIONS、状态码语义、noGRPCHeader/noSSEHeader | **必做** | wire 必需或成本极低 |
| **标准 TLS（`security: tls` 全链路）** | **必做** | 客户端与服务端终结覆盖 tcp/ws/httpupgrade/xhttp 双向；见 §4.1 |
| 未知 `xhttpSettings` 键启动期拒绝 | **必做** | `XhttpSettings` 加 `deny_unknown_fields`：上游未实现的键（placement 变体、obfs padding、xmux 等）全部改变 wire 形态，静默忽略会得到“看起来配了、行为却是默认值”的连接（上游回 400 或丢载荷）。另接受上游的另一个拼写 `splithttpSettings`（`infra/conf/transport_internet.go:61-62`） |
| mux 帧的传输级网络闸（`AllowedNetwork=UDP`） | **必做** | 对齐上游每个 splithttp 入站的 UDP-only 闸；只按账户 flow 闸会在 xhttp 上接受 TCP 目标的 mux 帧 |
| session/seq/uplinkData 的 query/header/cookie placement 变体 | 有条件（fail-closed） | wire 可见且两端必须一致（上游服务端 `auto` 兼容任意 placement，其余不匹配即断）。除非有具体的 CDN/WAF 拦截实例，否则不做；不做的代价由未知键拒绝兜住（配错就启动报错，不会静默走默认值）。行为：v26.10.17 客户端配 `sessionIDPlacement: header` + `sessionIDKey` 打 rs 服务端 → 会话建立失败（20s 预算内 fail-closed），同服务器后续默认 placement 会话照常工作；`xPaddingPlacement` 单独设置**不改变 wire**（仍发默认 query-in-header 形态），不构成偏差探针；session placement 变体需配 key（上游校验非 path 必须给 key）。该变体行为当前 NOT-RUN（无 e2e） |
| xPaddingObfsMode | 有条件（fail-closed） | wire 可见且两端必须一致（不匹配上游服务端回 400）。同上：不做，但配错时启动报错。行为：v26.10.17 客户端开 `xPaddingObfsMode: true` 后，padding 从 Referer query 改发专用 `X-Padding` 头（携带完整填充 URL）且完全不带 Referer 头；rs 只从 Referer/URL query 提取 → 400 → 会话 fail-closed，服务器后续默认会话照常（该变体行为当前 NOT-RUN，无 e2e）。`xPaddingPlacement`/`xPaddingMethod`/`xPaddingKey` 旋钮单独设置不改变 wire |
| uplinkHTTPMethod | 做不做都行 | 服务端接受任意方法（`hub.go:188-193`），无服务端对应项；约十行代码，价值低 |
| xmux（H2 复用预算） | 不做（零 wire 字节） | 纯客户端调参（连接数、会话数、h2 PING），上游服务端完全不感知 xmux（`hub.go` 无 xmux 引用），不实现旋钮不影响互通。值得保留的是 rs 侧“会话表按 session id 键控”的设计（core 客户端开 xmux 时会在一条连接上跑多个会话），以及 h1 上行已有的连接池。注：上游重 pin 前默认 `maxConcurrency=1`、v26.10.17 默认 `maxConnections=3`，rs 忽略该键；v26.10.17 校验 `maxConnections` 与 `maxConcurrency` 互斥不可同配。行为：v26.10.17 客户端配 `xmux.maxConnections=3` 打 rs plain xhttp 服务端时零 wire 字节预测成立；该场景 e2e 当前 NOT-RUN |
| downloadSettings 下行连接 security | **必做** | plain VLESS 与 REALITY 两条出站的下行连接均支持 none/tls（REALITY 另有 reality）；嵌套 `tlsSettings` 的非法键启动期报错 |
| h3 / QUIC | 不做 | 上游由 ALPN `["h3"]` 触发（`dialer.go:82-99`），需整套 QUIC 栈（rs 无 QUIC，crypto 无 QUIC 密钥）；成本与收益不成比例 |
| browser dialer | 不做 | 上游由环境变量 `XRAY_BROWSER_DIALER` 启用而非配置项，与 REALITY 互斥，且上游自己就不支持双向流（`browser_client.go:25-27`） |
| Vision flow over xhttp | 不做 | 上游同样不支持：splithttp 出站把连接包成 `splitConn`（`transport/internet/splithttp/dialer.go:407`），而 Vision 分支要求连接本身是 `*tls.Conn`/`*reality.Conn`（`proxy/vless/inbound/inbound.go:575`，命中即报 “XTLS only supports TLS and REALITY directly for now.”）。做它等于分叉 |
| mux.cool over xhttp（连带 XUDP 666） | 暂不做 | 价值在“单连接多路复用 UDP”与 cone 复用；但 Vision+xhttp 上游不支持（上一行），故 XUDP-over-xhttp 缺少主要使用场景。成本中等（mux 的传输层要从“raw REALITY tunnel”改成“xhttp 会话流”）。触发条件：出现以 xhttp 承载大量 UDP 关联的真实部署 |
| UDP over xhttp | 支持（plain VLESS 形态） | VLESS `Command::Udp` 的 UDP 关联可承载于 xhttp 会话流：rs↔rs、rs→core、core→rs 三向 plain（security=none，packet-up over h1.1）与 rs↔rs REALITY+xhttp（auto→stream-one over h2）各一个真实 UDP 数据报往返（互通 e2e 当前 NOT-RUN）。XUDP 666 与 Vision flow 不覆盖（上游同样不支持，见 §1.3） |

### 4.1 标准 TLS

标准 TLS 下 `auto` 选择 `packet-up`。XUN 客户端在本地上行结束时停止发送 POST，但继续接收下行 GET；没有单独的上行 EOF 帧，因此 xray-core 服务端的目标连接不一定立即释放。`stream-one` 则可通过同一 HTTP/2 流的 `END_STREAM` 传递上行结束。

`xray-tls::x509`（DER 解析 + 链构建 + SAN 主机名 + 信任源）、`xray-crypto::verify`（RSA PKCS#1 v1.5 / RSA-PSS / ECDSA P-256/P-384）、`xray-tls::tls_client`（标准 TLS 1.3 客户端）与 `xray-tls::tls_server`（入站终结）支持 `security: tls` 在 tcp/ws/httpupgrade/xhttp 双向生效；`downloadSettings` 下行连接也可配 tls（plain VLESS 与 REALITY 两条出站均支持）。`tls_interop.rs` 中的 XHTTP 双向用例指定 `stream-one`，不验证 `packet-up` 的关闭行为或独立下行连接。

依赖选型：`rsa`、`p256`（RustCrypto，与现有 ml-kem/ml-dsa 同源，不引入 rustls/ring/aws-lc-rs）+ X.509 解析器 + 信任源。收益不限于 xhttp：同时覆盖 VLESS+tcp+tls、ws+tls、httpupgrade+tls。

## 5. 风险与开放决策

| # | 风险/决策 | 处置 |
|---|----------|------|
| R1 | 上游演进快：padding 强制 400 为 v26.10.17 行为，重 pin 前版本未必一致，wire 仍在动 | 以 v26.10.17 源码为行为对齐基准；互通二进制 pin 为 v26.11.9；升级 pin 时重新核对 wire 差异 |
| R2 | `h2` crate 此前仅用于控制面，数据面吞吐未经验证 | 吞吐结论以与 all-xray-core xhttp 栈同轮对照为准，不预设阈值 |
| R3 | 无真实 CDN e2e 环境 | interop 以 pinned core 直连为准；CDN 的缓冲与超时行为未经本仓验证 |
| D1 | HTTP 语义进数据面 + `h2` 数据面复用 | 本文 §3 |

## 6. 验收口径

> 本节为 XHTTP 特有口径。

- interop：rs↔core 双向覆盖 REALITY+xhttp（auto → stream-one/stream-up 裁决路径）与 security=none packet-up；负路径：坏 path/host → 404、缺/坏 padding → 400、mode 形状不符 → 400、不支持的方法 → 405、超 scMaxEachPostBytes → 413、stream-up push 冲突 → 409。mode 形状检查由 rs↔rs 回环测试覆盖（h1/h2 各形状正负路径）；
- h1 真实客户端形状：stream-up 请求体 chunked 帧化（Go `io.Pipe`）解码、200 响应 chunked 编码 + 心跳分帧，rs↔rs 回环测试覆盖；
- `cargo nextest run --workspace` 全绿；`cargo clippy` 触碰文件零新增告警；
- 吞吐：10 MiB 回环对照 all-xray-core 同轮测量，验收线同轮修订（不预设）。

## 7. 行为钉子

> 当前树无 XHTTP 行为钉子测试入口，下表所列测试均记 NOT-RUN；行为描述保留为设计断言。

| 行为 | 钉子 |
|------|------|
| h1 下行响应分帧 | `crates/xray-transport/src/xhttp/h1.rs` `mod tests`：chunked 解码（扩展/trailer/无终止符干净收尾）、Content-Length 精确收尾不依赖 EOF（`content_length_response_ends_at_the_framing_not_eof`）、冲突 Content-Length fail-closed 拒收（`conflicting_content_length_refuses_the_message`）、请求体 Content-Length 收尾（`body_reader_respects_content_length`） |
| h1 下载 GET `Connection: close` | `crates/xray-transport/src/xhttp/client.rs` `mod tests`：`h1_download_get_carries_connection_close`（线上头断言 + Content-Length: 0 下载端到端） |
| packet-up 重发边界 | `client.rs` `mod tests`：零字节已发出才可重发——h2 begin 相位死亡换新连接重发（`h2_connection_death_redials_and_resends`）、h2 已上线失败不重发（`h2_post_send_failure_does_not_resend`）、h1/h2 确定性拒绝传播不重发（`h1_rejection_propagates_without_redial`、`h2_rejection_propagates_without_redial`） |
| 服务端 seq 去重 | `crates/xray-transport/src/xhttp/queue.rs` `mod tests`：已消费同 seq 重发丢弃不复制（`duplicate_consumed_seq_is_dropped`；上游对照 `upload_queue.go:97-121` `Read` 静默丢弃 `Seq < nextSeq`） |
| 会话相位与终结 | `crates/xray-transport/src/xhttp/server.rs` `mod tests`：相位与迁移收在 `SessionSlot`（带数据的枚举，相位即值）+ 纯 `step` 转移函数（`StepLease` 报告 did-not-transition，调用方不自行重推），测试直接驱动 `SessionTable`。GET 到达即已连且不被回收（`get_first_registers_connected_entry_surviving_reaper`）、上传先到时 GET 标记同一队列（`get_marks_upload_first_session_connected`）、未连会话 TTL 后被回收（`unconnected_entry_reaped_after_ttl`）、GET 结束后上传被拒（`upload_after_get_end_is_refused`）、新 GET 清除墓碑并恢复上传（`get_clears_the_tombstone_and_resumes_uploads`）、墓碑 TTL 后过期（`tombstone_expires_after_the_ttl`）。**墓碑只由持有槽位的那个 GET 生成**：`end_download` 携带世代号，被取代 GET 的迟到结束不终结仍在流式下行的下载（`late_download_end_from_a_superseded_get_keeps_the_live_download`）、重复结束不延长拒绝窗口（`repeated_download_end_does_not_extend_the_tombstone`）、旧世的墓碑 reaper 不清除新世墓碑（`stale_tombstone_reaper_does_not_clear_a_newer_tombstone`）。下行 pump 结束即释放槽位，不依赖请求处理器存活（`download_slot_is_released_when_its_downlink_pump_ends`）；reaper 交叠在注册与标记之间时 GET 仍拿到会话队列（`get_queue_stays_the_session_queue_under_reaper_interleave`）。HTTP 面 409 行为当前 NOT-RUN（无对应 e2e） |
| 上传队列准入 | `UploadQueueTx`：等待容量的 payload 阻止 reader 抢占尾部。reader 等待入队时独占尾部，取消可回滚；入队后即使 HTTP 应答失败也不撤销。最后一个读者释放后，等待容量的上传失败。 |
| 回归 | 既有 xhttp rs↔rs 回环（h1/h2 各形状正负路径）、全 workspace 测试不回退 |
