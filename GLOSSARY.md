# GLOSSARY

本文件收录 XUN / REALITY 生态的核心术语，供阅读协议文档与设计文档时快速对照词义；定义只描述领域含义，不涉及实现细节。

**配置漂移** — 磁盘上的配置与运行实例最近一次成功应用的配置不一致。漂移不等同于校验失败，也不一定需要重启。

**REALITY** — 一种传输层伪装协议：服务端在 TLS 握手中对通过认证的客户端出示自行签发的临时可信证书，对外则表现为一个普通的 HTTPS 网站。权威文档：[XTLS/REALITY](https://github.com/XTLS/REALITY)；本地见 docs/01-reality-protocol.md。

**标准 TLS（`security: tls`）** — 相对于 REALITY 的普通 TLS 1.3 承载：客户端验证服务器证书链与主机名，服务端用配置的证书/私钥自行终结 TLS；可叠加在 tcp/ws/httpupgrade/xhttp 之上，是与 xray-core 互通的 CDN 形态前提。线级事实与实现口径见 docs/01a-protocol-details.md §11。

**TLS 终结** — 入站在自身完成标准 TLS 握手（区别于 REALITY 的临时证书路径），使后续传输升级（ws/httpupgrade/xhttp）跑在加密流之内。见 docs/01a-protocol-details.md §11.10。

**AuthKey** — 认证密钥。客户端与服务端经临时 ECDH 共享密钥派生出的对称密钥，用于加密握手中的认证数据及验证临时证书签名。见 docs/01-reality-protocol.md §3。

**ShortId** — 短标识符。客户端嵌入认证数据中的 0–8 字节标识，服务端据此区分不同客户端或用途。见 docs/01a-protocol-details.md。

**自定义 ID（美化 UUID）** — VLESS 账号 `id` 的非标准拼写：1–30 字节任意字符串，经 `SHA-1(零 UUID ‖ 原串) 前 16 字节`确定性派生成 UUID（version 5 + RFC variant 位）。xray-core `common/uuid.ParseString`（uuid.go:67）同名语义；解析器为 `xray_vless::protocol::Uuid::parse`。genconfig 拒绝该形态（分享链接与主流客户端不携带）。

**SessionId** — TLS ClientHello 中的会话 ID 字段，REALITY 将其复用为加密认证数据的载体（偏移 39 字节起，密文 + AuthKey 截断）。见 docs/01a-protocol-details.md §1。

**临时可信证书** — 服务端在客户端认证通过后生成的特殊证书，不依赖 CA，客户端用 AuthKey 校验其签名后信任之。见 docs/01-reality-protocol.md §3.2。

**回落 (Fallback)** — 服务端对未通过 REALITY 认证（或主动探测）的连接不做拒绝，而是按普通 HTTPS 站点处理或转发到目标网站 `dest`，使主动探测无法识别代理存在。见 docs/01-reality-protocol.md §3.3。

**回落分流表 (fallbacks)** — VLESS 入站 settings 中的匹配表：客户端认证成功后，若首个应用数据块不是 VLESS 请求（过短、版本字节非 0 或 UUID 校验失败），按 SNI（name）、ALPN、HTTP 路径（path）逐级匹配（各级含 `""` 通配默认项），将连接转发到对应 `dest`。触发判定语义见 docs/design/reality-fallback-auth.md；匹配表、xver 与限速见 docs/design/fallback-demux.md。

**回落限速 (LimitFallback)** — REALITY 服务端对未通过认证、被转发到 `dest` 的回落流量施加的带宽上限。上行（客户端→目标）与下行（目标→客户端）分别配置，每个方向由 `afterBytes`（起始豁免字节数）、`bytesPerSec`（持续速率）、`burstBytesPerSec`（突发容量）描述。目的是防止回落入口被当作免费代理滥用。

**PROXY 协议头 (xver)** — 回落转发时前置在发往 `dest` 的首批字节之前的 PROXY protocol 头（xver=1 文本 v1、xver=2 二进制 v2），向回落目的传递真实的客户端/服务端地址端口。见 docs/design/fallback-demux.md。

**Spider 模式（SpiderX/SpiderY）** — 社区文档声称客户端收到真实证书时进入的爬虫伪装行为模式（SpiderX 指被仿真目标网站，SpiderY 是行为参数数组）。属伪需求：xray-core 真实证书路径为报错 + 通用重试、无抓取行为（v26.10.17 一致），XUN 亦不实现——真实证书路径即断连（`HandshakeResult::RealCertificate`）。见 docs/01-reality-protocol.md §4.2、docs/01a-protocol-details.md §5.1。

**X25519MLKEM768** — X25519 与 ML-KEM-768（Kyber）的混合密钥交换算法，同时获得经典与后量子安全性，REALITY 握手中作为 key_share 的可选算法。见 docs/01-reality-protocol.md §5.2。

**ML-DSA-65** — 基于格的后量子数字签名算法（Dilithium 参数集 65），REALITY 临时证书签名使用的后量子方案。见 docs/01a-protocol-details.md §2.3。

**分享链接 `pqv`** — VLESS 分享链接中携带 REALITY ML-DSA-65 验证密钥（对应配置字段 `mldsa65Verify`）的查询参数，值约为 2603 个 base64url 字符（1952 字节公钥）。参数名大小写敏感；为空时不输出。规范依据 XTLS/Xray-core discussion #716 §4.4.7；本地见 docs/design/share-link-pqv.md。

**VLESS** — Xray 生态的极简传输协议：认证后载荷透明转发，不引入自身加密，依赖外层 TLS/REALITY 提供安全性。权威文档：[XTLS/VLESS](https://github.com/XTLS/Xray-core/blob/main/infra/conf/VLESS.md)；本地见 docs/03-core-modules.md §5。

**Flow** — VLESS 出站/入站配置中的流控字段，声明所使用 XTLS 传输模式（如 `xtls-rprx-vision`），决定流量处理方式。见 docs/design/xtls-vision.md §3.4。

**XTLS Vision (xtls-rprx-vision)** — 当前推荐的 XTLS 流控实现：检测内层 TLS 握手完成后切换到免解密的直接转发，并以 padding 消除流量特征。见 docs/design/xtls-vision.md。

**Padding** — 填充字节。Vision 在数据包尾部追加随机长度（0–900 字节）的填充以抹平包长特征；uTLS 也借同名 TLS 扩展填充 ClientHello。见 docs/design/xtls-vision.md §3.3、RFC 7685。

**Splice** — 零拷贝直接转发模式：握手完成后数据在内核态直通（Linux `splice()` 系统调用），不经过用户空间解密。见 docs/design/xtls-vision.md §6.3。

**uTLS** — Go 的 TLS 客户端库（refraction-networking/uTLS），可模拟真实浏览器的 ClientHello 指纹，xray-core 用它做客户端指纹伪装。权威文档：[uTLS](https://github.com/refraction-networking/utls)；本地见 docs/design/utls-support.md。

**TLS 指纹** — 从 ClientHello 的密码套件、扩展及顺序等特征计算出的标识，用于识别 TLS 客户端的真实身份（如区分真实浏览器与代理工具）。见 docs/design/utls-support.md §1。

**Roller** — 指纹切换器。uTLS 的功能：当某种客户端指纹被封锁时自动轮换并尝试其他指纹直到连接成功。rs 未实现（暂缓，重启条件见 docs/design/utls-support.md 范围注记）。

**Fake Session Tickets** — 伪造会话票证。uTLS 的功能：生成看似合法的会话恢复数据以隐藏握手/重连特征，避免被基于会话行为的检测识别。rs 不需要：xray-core REALITY 客户端显式 `SessionTicketsDisabled: true`，REALITY 连接不走会话恢复（判据见 docs/design/utls-support.md 范围注记）。

**GREASE** — Generate Random Extensions And Sustain Extensibility（RFC 8701）。在 ClientHello 中注入随机的保留值，防止 TLS 生态对固定取值僵化；是指纹模拟的重要成分。rs 实现见 `crates/xray-tls/src/fingerprint/`（builder 以随机值替换 GREASE 占位）。

**入站 (Inbound)** — 代理接收外部连接的一端（如服务端监听端口接收客户端流量）。权威文档：[Xray 配置](https://xtls.github.io/Xray-docs-next/)；本地见 docs/00-overview.md、docs/02-architecture.md。

**出站 (Outbound)** — 代理向外发起连接的一端（如客户端向服务端发起 REALITY 连接）。同上。

**目标 (Destination)** — 代理转发的最终目的地，由地址（域名、IPv4 或 IPv6）与端口组成，是 VLESS 请求头、mux 会话目标、路由决策与出站拨号共用的同一个领域概念。地址种类（域名/IP）是目标的语义属性而非文本形式：域名规则只匹配域名目标，IP 规则只匹配 IP 目标。见 docs/02-architecture.md §4.1。

**FinalRule (finalRules)** — freedom 出站拨号前的外发规则：按网络/端口/IP 多维匹配，首条命中决定放行或黑洞；用户规则之后还有按入站协议决定的默认规则（vless 等公网型入站默认黑洞私网/环回目标，socks/http 豁免）。黑洞指上游数据被读弃、下行静默、连接随机挂住一段时间后关闭，使探测方无法区分被阻目标与慢目标。权威依据：xray-core v26.10.17 `proxy/freedom`；见 docs/design/freedom-final-rules.md。

**mux.cool** — Xray 生态的多路复用子协议：在单条代理连接内以「会话」为单位承载多个并发流，复用端把各会话的帧串行化在一条隧道上，解复用端按会话目标分别转发，从而摊薄每流的建连成本。权威依据：docs/01a-protocol-details.md §8（xray-core v26.10.17）；设计见 docs/design/mux-cool.md。

**XUDP** — UDP over mux 的会话关联机制：Vision 流控下的 UDP 请求被改写为目的 `v1.mux.cool:666` 的独立 mux 帧流（SessionID 恒 0），多条 UDP 关联的下游上游 socket 借 GlobalID 复用，获得 full-cone 型逐包寻址；9527 复用形态下 Target=UDP 的常规 mux 会话同样适用。权威依据：docs/01a §8.5；设计见 docs/design/udp-over-mux-xudp.md。

**GlobalID (XUDP Global ID)** — XUDP 帧流的 8 字节关联标识：客户端对同一（源，目的）二元组保持稳定，服务端仅用作上游复用键（重连复用同一上游 UDP link），不校验其与地址的关系；全 0 视为普通 UDP 会话。见 docs/01a §8.5。

**AllowedNetwork（mux 帧的目标网络闸）** — 上游设在入站上下文上的单值闸：splithttp（即 XHTTP）入站一律置 `UDP`，故承载于 xhttp 的 mux 隧道只接受 UDP 目标会话，New 帧带 TCP 目标即拆整条隧道。它与账户级的闸并列（Vision 账户的 mux 隧道同样只走 UDP），两者取交集。权威依据：xray-core `app/proxyman/inbound/inbound.go` 与 `common/mux/server.go`（v26.10.17）；rs 侧实现见 docs/design/xhttp-transport.md §3.3。

**早数据 (Early Data, ed)** — WebSocket 传输的首包携带机制：客户端把升级请求发出后、等待 101 响应期间就要发送的应用数据，经 `Sec-WebSocket-Protocol` 头（base64url 编码）随握手一并发送，窗口大小由配置 path 中的 `?ed=<n>` 查询参数声明。见 docs/01a-protocol-details.md §9.1。

**HTTPUpgrade** — Xray 生态的伪 WebSocket 升级传输：握手形状与 WebSocket 升级相同但不含 Sec-WebSocket-Key/Accept，服务端精确校验 path/host/升级头后回固定 101，其后即裸字节流（无帧化），用于穿过的 CDN/网关只认升级形状、不校验 WebSocket 细节的场景。见 docs/01a-protocol-details.md §9.3。

**XHTTP** — Xray 生态的 HTTP 承载传输（上游内部名 splithttp）：把代理连接拆装为普通 HTTP 请求/响应，无需升级握手即可穿过 CDN 与标准 Web 服务器。上行按模式分流：packet-up 为多个短命 POST（seq 递增），stream-up 为单条流式 POST，stream-one 为单连接全双工。下行为 GET 长响应，SSE 形头防中段缓冲。session/seq 经 path 携带（缺省）；xPadding 填充抹平请求特征，服务端对空 padding 回 400。REALITY 之下 HTTP 版本恒为 h2；`mode=auto` 时裁决规则为：REALITY 且有 downloadSettings 选 stream-up，仅 REALITY 选 stream-one，否则 packet-up。权威依据：xray-core v26.10.17 `transport/internet/splithttp`；设计见 docs/design/xhttp-transport.md。

**geo 资产 (geoip.dat / geosite.dat)** — v2ray 生态的 IP 段与域名分类数据库：geoip.dat 按国家/地区码映射到 CIDR 段列表组织，geosite.dat 按分类标签 (tag) 映射到域名条目组织，条目分子串 (Plain)、正则 (Regex)、根域 (Domain)、精确 (Full) 四种匹配类型；路由规则以 `geoip:<码>` 与 `geosite:<标签>` 引用，是实现与 xray-core 生态数据面兼容的分类路由基础。见 docs/design/geo-routing.md。

**嗅探 (Sniffing)** — 入站对连接首包做协议识别：从 TLS ClientHello 提取 SNI、从 HTTP 请求头提取 Host，得到连接的目标域名。BT 握手（TCP）与 uTP SYN（UDP）命中无域，只产出 `bittorrent` 协议元数据。命中后默认把出站目标替换为该域名（代理链路改为远端解析）；`routeOnly` 时域名仅用于路由匹配，出站仍使用原目标；协议元数据无条件写入，不受 `destOverride` 门控（`destOverride` 只门目的地替换）。透明网关场景下，嗅探是把「只有 IP 的流量」接入 geosite 分流的前提。上游依据：xray-core-src `app/dispatcher/sniffer.go`、`infra/conf/xray.go`（v26.10.17）；rs 实现见 docs/design/sniffing.md。

**dokodemo-door** — Xray 的透明/转发入站协议：客户端不讲任何代理协议，流量由 iptables（REDIRECT/TPROXY）导入或直接连到入站端口，rs 把连接转发到原始目的地（`followRedirect` + 透明 steering）或固定改写目的地（`rewriteAddress`/`rewritePort`，缺省从监听地址按族回退）。TCP 原目的地有两路径：tproxy 模式为 accepted 连接的 LocalAddr（内核 TPROXY 保留），redirect 模式为 `SO_ORIGINAL_DST` 读回；环回检测阻断代理自拨环。透明 UDP 的处理：tproxy 模式每包从 `RECVORIGDSTADDR` 控制数据解析原目的地，FakeUDP socket（bind 原目的地 IP:port + IP_TRANSPARENT/REUSEADDR/REUSEPORT）以原目的地身份回包，redirect+UDP 编译期拒绝（UDP 无原目的地可恢复）。上游依据：xray-core-src `proxy/dokodemo/`、`app/proxyman/inbound/worker.go`（v26.10.17）；rs 实现见 docs/design/dokodemo-tproxy.md。

**unix 入站（dsWorker）** — 监听 Unix domain socket 的入站形态：配置里 `listen` 非 IP 字面量（绝对路径、相对路径、主机名皆可）且无 `port`（core `always.go` 的 `PortList == nil` + UNIX 网络分支，`dsWorker`）。连接经同一 handler 管线处理（core dokodemo 的 UNIX 网络在 Process 内转为 TCP；目的地的本地端口回退不可用，rewrite 需显式 `settings.port`，缺省地址为 `localhost`）。core 侧仅 dokodemo 支持（其 `Network()` 在允许 TCP 时自动追加 UNIX；socks 只报 TCP，unix 入站静默不建 worker）；rs 支持 dokodemo（rewrite/MITM）+ socks（socks-unix 为 rs 扩展）。关闭时 socket 文件被删除（Go `unlinkOnClose` 语义）。见 docs/design/dokodemo-tproxy.md §2。

**portMap** — dokodemo-door 的按监听端口改写表。键为 accepted 连接 LocalAddr 的端口字符串（TCP 为监听端口；UDP 为 listener 端口——core UDP 与 TCP 走同一 `Process`）；值为 host:port 字符串且两段独立（空段保留合成侧：只改端口写 `:9090`、只改地址写 `host:`）。仅在 `!followRedirect` 的 rewrite 分支消费，且在缺省合成**之后**无条件应用——同时覆盖缺省回退与显式 `rewriteAddress`/`rewritePort`。典型用途：TPROXY 透明网关固定原端口分流（原端口 53 改写为本地 DNS）、同一入站按源端口语义分叉。上游依据：xray-core-src `proxy/dokodemo/dokodemo.go:118-127`、`infra/conf/dokodemo.go:40-42`（v26.10.17）；rs 实现见 docs/design/dokodemo-tproxy.md。

**MITM 模式（dokodemo）** — dokodemo-door 的中间人终结形态：入站 `security:tls` 终结客户端 TLS（用自己的证书）。`followRedirect` 且无可恢复原目的地（tproxy off，或 REDIRECT 提取失败）时，以 ClientHello 的 SNI 为目的地（`<SNI>:<settings.port>`），上下文（SNI + ALPN 非 h2 即 1.1 标记）随连接交给出站。freedom 带 `serverName/alpn/verifyPeerCertByName: "frommitm"` 三键时，按该上下文向上游重加密：SNI 换 mitm 名，alpn 按 1.1 标记展开为 `http/1.1` 或 `h2`+`http/1.1`，证书校验按 mitm 名及其父域链（`frommitm` 标记展开为父域优先的候选名列表，任一验证成功即通过）。用途：网关侧按域名分流/审计 TLS 流量（客户端须信任 dokodemo 证书或禁校验）。上游依据：xray-core-src `proxy/dokodemo/dokodemo.go:113-132`、`transport/internet/tcp/dialer.go:34-72`、`common/session/context.go`（v26.10.17）；rs 实现见 docs/design/dokodemo-tproxy.md。

**嗅探协议维度 (protocol)** — 路由规则按嗅探到的应用层协议分流：`protocol` 维度对嗅探结果做前缀匹配（"http" / "tls" / "bittorrent" / "fakedns" / "fakedns+others"），任一条目命中即中，与规则内其他维度 AND 组合。嗅探命中即写入协议，`routeOnly` 不抑制。TCP 与 UDP 均携带：TCP 由 http/tls/bittorrent 嗅探器写入（BT 无域，是本维度在 BT 流量上的唯一用途）；UDP 由 FakeDNS 反查（`"fakedns"`）或 uTP SYN（`"bittorrent"`）写入，路由决策在（association, 目的地）的首 datagram 定死。上游依据：xray-core-src `app/dispatcher/default.go`（写入点）、`app/router/condition.go`（protocol matcher）（v26.10.17）；rs 实现见 docs/design/routing-strategy.md、docs/design/fakedns.md 与 docs/design/sniffing.md。

**BT 嗅探器 (BitTorrent sniffer)** — TCP 嗅探器：首字节 19 + `"BitTorrent protocol"` 字面（对等协议握手前缀）即命中，protocol 元数据为 `bittorrent`，无域、永不替换目的地；不足 20 字节 NeedMore，错字面/错 marker 确定性未命中。典型用途是 `protocol: ["bittorrent"]` 路由规则把 BT 流量指向 blackhole 或专用出站。上游依据：xray-core-src `common/protocol/bittorrent/bittorrent.go`（v26.10.17）；rs 实现见 docs/design/sniffing.md。

**uTP** — BitTorrent 的 UDP 传输协议（BEP 29，libutp 系）：20 字节头（首字节 type|version，ST_SYN = 0x41）与扩展链（每项含 next kind、u8 长度与体）。uTP 嗅探器只认 ST_SYN v1 首包，命中要求同时满足：timestamp difference 为 0、扩展链全部合法、恰耗尽整个载荷。扩展链合法性判据：kind 1 sel-ack len≥4 且 %4==0，kind 2 ext-bits len==8，其他 kind 拒绝。命中后 protocol 元数据为 `bittorrent`，无域。上游依据：xray-core-src `common/protocol/bittorrent/bittorrent.go`（v26.10.17，判据同文件 uTP 分支）；rs 实现见 docs/design/sniffing.md。

**QUIC 嗅探器** — UDP 嗅探器：识别 QUIC 长头 Initial 包，解出 ClientHello 提取 SNI。密钥调度按 RFC 9001 §5.2：先 HKDF-Extract(版本 salt, DCID)，再 expand `client in` 得 `quic hp/key/iv`，v2 label 前缀 `quicv2`；版本表覆盖 draft-29（`0xff00001d`）/ v1（`0x00000001`）/ v2（`0x6b3343cf`）三套 salt。头部保护移除用 sample（固定取 pn 起始 +4 的 16 字节）过 AES-128-ECB 单块取 mask（RFC 9001 §5.4.2）；载荷为 AES-128-GCM（nonce = IV ⊕ 左对齐 pn，AAD = 含未遮蔽 pn 的扩展头）。CRYPTO 帧流跨合并包重组（32767 上限、间隙零填充），帧型白名单外即确定性放弃；`restPayload` 前导零剥离后继续读下一包。与 TLS 嗅探器共享 ClientHello/SNI 解析（core 同构）。命中携带域名，`destOverride: "quic"` 门控目的地替换，protocol 元数据写 `quic`。上游依据：xray-core-src `common/protocol/quic/sniff.go`（v26.10.17）；rs 实现见 docs/design/sniffing.md。

**FakeDNS** — 网关式 fake IP 解析：DNS 模块的 `"fakedns"` 上游把域名查询应答为保留段池内地址（缺省池为 `198.18.0.0/15` 与 `2001:2::/48`，LRU 容量 `poolSize`）。TTL 恒 1 且永不写缓存（LRU 逐出后缓存会回死地址）。后续连接携落池 IP 到达时，嗅探门免载荷反查把路由/拨号目标换回池内域名（`destOverride: "fakedns"`；落池未命中退化为载荷嗅探即 `"fakedns+others"`，不受 destOverride 过滤）；`domainsExcluded` 排除域名整个替换不应用。客户端拿到的应答地址随分配基址（当前时间）变化，不可逐字节对齐，对齐以池归属、恢复域名、路由决策为准。上游依据：xray-core-src `app/dns/fakedns/`、`app/dispatcher/fakednssniffer.go`、`infra/conf/fakedns.go`（v26.10.17）；rs 实现见 docs/design/fakedns.md。

**路由解析策略 (domainStrategy)** — 路由在域名规则与 IP 规则之间的解析兜底策略：`AsIs` 不兑底（域名规则只配域名目标、IP 规则只配 IP 目标）；`IPIfNonMatch` 在全部规则未命中且目标是域名时，解析为 IP 后重跑全部规则；`IPOnDemand` 遇到 IP 规则即时解析。上游依据：xray-core-src `app/router/router.go`、`infra/conf/router.go`（v26.10.17）；rs 实现见 docs/design/routing-strategy.md §2-§3。

**DNS 模块 (dns)** — 顶层 `dns` 配置面驱动的最小解析模块：UDP、TCP、DoH nameserver（可带域名过滤，`skipFallback` 排除回退序列）、静态 hosts（键缺省精确匹配）与响应缓存（`disableCache` 可关）。查询按次序执行：族交集硬空先判，随后 hosts 先行（命中但无符合族地址即硬空，不查服务器），然后过滤命中优先排序，最后串行首个非空胜；`queryStrategy` 限制查询族（UseIP/UseIPv4/UseIPv6）。消费方：freedom 拨号族策略、路由解析策略与 DNS 出站劫持；`"fakedns"` 上游见 FakeDNS 词条与 docs/design/fakedns.md，DoH 上游见 DoH 词条与 docs/design/dns.md §2-§3。上游依据：xray-core-src `app/dns/dns.go`、`infra/conf/dns.go`（v26.10.17）；rs 实现见 docs/design/dns.md。

**拨号地址族策略 (domainStrategy，freedom)** — freedom 出站对域名目标拨号时的地址族策略：`AsIs` 缺省交系统解析；`UseIP*` 五族经 DNS 模块解析后拨解析出的 IP（解析为空回落系统拨号）；`ForceIP*` 五族解析为空即拨号失败；`targetStrategy` 非空时优先于 `domainStrategy`。上游实际旋钮是 `sockopt.domainStrategy`（freedom proto 级字段已 inert），rs 以 freedom settings 级键作为唯一旋钮、语义取上游 dialer 路径。上游依据：xray-core-src `infra/conf/freedom.go`、`transport/internet/config.go` 策略表、`transport/internet/dialer.go`（v26.10.17）；rs 实现见 docs/design/dns.md §2-§3。

**DNS 出站劫持 (dns outbound)** — `protocol:"dns"` 出站把分流到它的 DNS 查询就地终结：规则矩阵（action = qType × domains，rCode）每条查询先匹配先赢——hijack（经内部 DNS 模块按族应答，命中非 A/AAAA 按规则 rCode 拒）、return（按 rCode 拒）、drop（静默）、direct（原样转发上游）；UDP 53 逐报文，TCP 53 为 2 字节长度前缀帧。网关场景把内网 DNS 收拢到 rs 的 DNS 面（拦截/分流/缓存）。上游依据：xray-core-src `proxy/dns/`、`infra/conf/dns_proxy.go`（v26.10.17）；rs 实现见 docs/design/dns-hijack.md。

**DoH (DNS over HTTPS, RFC 8484)** — DNS 模块的 HTTPS 上游：nameserver 地址 `https://host[:port][/path]`（TLS）或 `h2c://…`（明文 prior-knowledge）；查询为 HTTP/2 POST `application/dns-message`（仅 POST，无 GET），per-server 单连接池复用（A/AAAA 并发交换共用一条连接，失效重连）。查询伪装成 Chrome 浏览器流量（伪装头集 + `X-Padding` 100–1000 base62 按 HPACK huffman 收益修正长度），TLS 侧强制证书校验（标准 TLS 客户端，内置 Mozilla roots）。与 xray-core 的行为差异：无 uTLS 指纹、无 EDNS0 padding/clientIP ECS、无 self-resolve 守卫（rs nameserver 域名走系统解析无环）、单交换 8s vs core 5s、无 h2 keepalive、事务 ID 随机 vs 恒 0、UA 版本固定、`+local` 拼写同语义保留。DoQ（RFC 9250）不做（无 QUIC 栈）。上游依据：xray-core-src `app/dns/nameserver_doh.go`、`app/dns/nameserver.go` scheme 分派、`common/utils/browser.go`（v26.10.17）；rs 实现见 docs/design/dns.md §2-§3。

**负载均衡器 (balancer)** — 路由规则的第二种目标形态：规则命中后不直接指出站，而是指向一个 balancer（出站候选集 + 选择策略 + 可选兜底出站），每次连接 / UDP 会话由策略从候选中挑选一个。候选集按 selector 前缀（`strings.HasPrefix`，非正则）筛出并排序；策略 `random`（缺省，均匀随机）与 `roundRobin`（排序后轮转）；`fallbackTag` 在挑选失败时兜底。探测面（Observatory leastPing/leastLoad/存活过滤）未实现，解析期拒绝。上游依据：xray-core-src `infra/conf/router.go`、`app/router/balancing.go`、`app/proxyman/outbound/outbound.go`（v26.10.17）；rs 实现见 docs/design/balancer.md。

**OnlineMap (在线 IP 表)** — xray-core 控制面的在线跟踪结构：每个用户一张表，按客户端源 IP 引用计数（连接建立 +1 并刷新 lastSeen、连接结束 −1、归零删除；localhost 不跟踪），`Count()` 即去重在线 IP 数，gRPC StatsService 的 `GetStatsOnline`/`GetStatsOnlineIpList`/`GetUsersStats` 均读它。见 docs/design/grpc-stats-service.md §2.3。

**gRPC StatsService** — xray-core 控制面的统计查询服务：h2c 明文 HTTP/2 + protobuf 的一元 RPC 面（无 TLS，API 面不触传输安全），提供 GetStats、QueryStats（pattern 为子串匹配非正则）、GetSysStats 与在线查询方法；服务名双注册 `xray.app.stats.command.StatsService` 与 v2ray 兼容别名，错误经 gRPC 状态码（如 NotFound 配「<name> not found.」措辞）与 grpc-message 传递，是面板生态读取计数器的标准接口。rs 在 `api.listen` 同端口上经 h2c 前导嗅探同时提供 HTTP/1.1 JSON 与该 gRPC 两面。权威依据：本地 xray-core-src `app/stats/command`；见 docs/design/grpc-stats-service.md。
