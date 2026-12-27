# 入站流量嗅探（sniffing）

> 行为对齐目标：xray-core v26.10.17（源码参考树 `xray-core-src/`）

## 1. 范围

入站 `sniffing` 配置面（`enabled` / `destOverride` / `routeOnly` / `domainsExcluded`）+ 五个嗅探器：TLS SNI / HTTP Host（TCP）、BitTorrent（TCP）/ uTP（UDP）、QUIC（UDP——Initial 解密提取 ClientHello SNI，域命中可替换目的地）。命中后按 core 语义替换路由/拨号目标；BT/uTP 无域，只产出 `protocol` 元数据供路由规则匹配。覆盖 socks / http / plain VLESS / REALITY 四类入站（REALITY 走其 plain 路径）与 SOCKS/dokodemo/VLESS/mux 的 UDP 首包路径。

本期不做：`metadataOnly` / `ipsExcluded`、透明入站 MITM 面。对未实现项，rs 在配置解析期响亮拒绝（`compile_sniffing` / `deny_unknown_fields`），不静默忽略。

## 2. core 语义基线（v26.10.17）

- **位置**：dispatcher 层。入站链接在 dispatch 时被缓存读包装，对首段载荷并行探测已启用的嗅探器（`app/dispatcher/default.go:285-317`）。
- **预算**：200ms cache deadline（`default.go:391`）+ 总缓冲 32KiB（`default.go:379`）。预算花完或读错，按「无嗅探结果」继续。
- **命中替换**：默认同时替换 `RouteTarget` 与 `Target`（路由视图与出站拨号都改为嗅探到的域名）；`routeOnly` 时只替换 `RouteTarget`，出站仍拨原目的地（`default.go:299-313`）。
- **失败语义**：嗅探失败 / 超时 / EOF 一律带已消费字节继续原目的转发，不断连（`default.go:299`）。
- **TLS 判定**（`common/protocol/tls/sniff.go`）：record 0x16 + major version 3；完整 ClientHello 的 extensions 必须恰好填满剩余字节（否则致命）；无 SNI 扩展即致命（非 need-more）；SNI 内控制字符 ≤ ' ' 即 need-more（QUIC 分包启发）；尾随 '.' 即致命（RFC 6066 §3，客户端已自行解析）；session_id > 32 即 need-more（同 QUIC 启发）。
- **HTTP 判定**（`common/protocol/http/sniff.go`）：7 方法前缀门控（大小写不敏感；短缓冲 = need-more，非方法 = 致命），然后要求完整 head；Host 剥端口（core `ParseHost`，默认 80 不参与）、小写归一。
- **嗅探器顺序**（`app/dispatcher/sniffer.go:39-43`）：TCP 固定 http → tls → bittorrent，UDP 固定 quic → utp。
- **QUIC 判定**（`common/protocol/quic/sniff.go`）：识别阶段——长头（0xc0）加已知版本查 VersionSpec 表（draft-29 `0xff00001d` / v1 `0x00000001` / v2 `0x6b3343cf`，各带 salt 与 label 前缀 `quic`/`quicv2`）；仅 Initial 包解密。解密分三步：RFC 9001 §5.2 密钥调度（先 HKDF-Extract(salt, DCID)，再 expand `client in` 得 `quic hp/key/iv`，v2 用 `quicv2` 前缀）；§5.4.2 头部保护（sample 固定取 pn 起始 +4 的 16 字节，AES-ECB 单块）；§5.3 nonce = IV ⊕ 左对齐 pn，AES-128-GCM 载荷解密（AAD = 含未遮蔽 pn 的扩展头）。帧处理：帧遍历只容 PADDING/PING/ACK/CRYPTO/CONNECTION_CLOSE(0x1c)，其余帧型即确定性失败；CRYPTO 流跨合并包重组（core `cryptoDataBuf`，32767 上限），包间隙零填充；restPayload 前导零剥离后才读下一包（core 同）。错误映射：`ErrNoClue`/`ErrProtoNeedMoreData` 时继续读（need-more），其余（非长头/未知版本/帧型/AEAD 失败）为确定性未命中。varint（RFC 9000 §16）> 65535 拒绝。
- **BT 判定**（`common/protocol/bittorrent/bittorrent.go`）：len < 20 → NeedMore；`b[0] == 19 && b[1..20] == "BitTorrent protocol"` → 命中，protocol `bittorrent`，无域。
- **uTP 判定**（同文件）：`b[0] == 0x41`（ST_SYN v1）、`b[8..12] == 0`（timestamp difference）、扩展链——kind 1（sel-ack）len ≥ 4 且 %4 == 0、kind 2（ext-bits）len == 8、其他 kind → None；链恰好耗尽整个载荷才命中，否则 NeedMore/None。
- **protocol 元数据无条件写**（`default.go:294-297` TCP、`:352-356` UDP）：嗅探 `err == nil` 即写 `content.Protocol`，先于 shouldOverride 判定；destOverride 只门目的地替换，不管元数据。
- **`domainsExcluded` 判定**（`default.go:232-247` `shouldOverride`）：`result.Domain()` 为空直接 false；域名命中 `ExcludeForDomain`（小写比较）→ false，即只否决目的地替换，此前已写入的 `content.Protocol` 不受影响。元数据相与载荷相同时命中时 core 返回 composite 结果（`sniffer.go:115-135`），`Domain()` 取元数据相、`Protocol()` 取载荷相、`ProtocolForDomainResult()` 取元数据相（destOverride 匹配用它）。
- **配置面**（`infra/conf/xray.go:63-94`）：`destOverride` 取值 `http` / `tls` / `quic` / `fakedns`，别名 `https` / `ssl` 均映射 tls；`bittorrent` 不是合法 destOverride 值（它是路由 `protocol` 维度的取值）。

## 3. rs 实现

- **`crates/xray-proxy/src/sniff.rs`**：`Sniffing`（`enabled` 布尔 + 编译后开关 tls / http / quic / route_only + FakeDNS 引擎句柄）、`probe`（http → tls → bittorrent 顺序无条件全跑，need-more 优先；destOverride 只门替换、不管执行）、`sniff_tls` / `sniff_http` / `sniff_bittorrent` / `sniff_utp`（逐条镜像 §2 判定）、`peek`（200ms / 32KiB 循环，永不失败）、`sniff_tcp`（门控入口，返回 `SniffRoute{route, dial, protocol}` + `SniffedStream`：disabled 时 `Raw` 零成本透传，启用时 `Replayed`（Prefixed）把消费字节回放给中继）、`udp_route`（UDP 首包相位，见下）、`sniff_seed`（mux 专用，仅对首帧种子判定）。命中载体 `Probe::Hit(Option<String>, SniffProtocol)` + `SniffHit{domain, protocol}`：BT/uTP 命中 domain=None，`wants(Bittorrent) = false`——永不替换目的地。
- **`Sniffing::udp_route(destination, first_datagram) -> (Destination, Destination, Option<SniffProtocol>)`**（返回三元组 route/dial/protocol，镜像 core `default.go:352-368` 的 RouteTarget/Target 分离延伸到 UDP）：Hit 时 route 与 dial 同为池域名、协议为 Fakedns；Excluded 时原样返回、协议 None；InPool 时走载荷相探测——域命中换 route 与 dial、协议 FakednsOthers，协议命中原样、协议 FakednsOthers，未命中原样、协议 None；No probe 时走 probe_udp（quic、utp 顺序，core sniffer.go:42-43），域命中且 `wants(Quic)` 时换 route/dial（`routeOnly` 时 dial 留原址），否则命中写协议原样。route 进路由上下文，dial 交出站拨号，协议进 RoutingContext 的 protocol 维度。
- **`sniff/quic.rs`**：`sniff_quic` 逐包循环镜像 core `SniffQUIC`——VersionSpec 表（draft-29/v1/v2 的 wire 版本、salt、label、Initial 类型位）、varint（RFC 9000 §16，65535 上限）、密钥调度（`initial_secret` = HKDF-Extract(salt, DCID)，expand-label `client in` 后派生 `quic hp/key/iv`）、HP 遮蔽（`xray-crypto::block::Aes128BlockCipher` 单块 AES-ECB，不引入新依赖）、AEAD 解密（`AeadCipher` AES-128-GCM detached，AAD = 扩展头）、`CryptoReassembly`（32767 窗口跨包重组、间隙零填充）、`parse_frames`（白名单帧型）、`strip_leading_zeros`；ClientHello 解析复用 `read_client_hello`（参数化 protocol，共享 SNI 扩展遍历与 need-more/致命判定）——core 同样共享（`quic/sniff.go` 调 `tls.ReadClientHello`）。测试侧 `build_draft29_initial` 是嗅探器的加密侧镜像（本地构造 draft-29 Initial 往返）。
- **入站接线（TCP）**：socks / http（overflow 字节作种子）、session.rs 的 plain VLESS 与 REALITY 非 Vision 路径（请求头后载荷作种子）、mux 入站（`sniff_seed`，见 §4）。Vision 连接不嗅探（见 §4）。
- **入站接线（UDP）**：`Dispatcher::open_udp` 携带第 5 参 `first_datagram: Option<&[u8]>`。socks / dokodemo 先收首包再建联再补发（`outbound.send(&first)`）；session.rs 用 `xray_vless::udp::parse_datagram` 从请求 payload 提取首帧（helper `first_framed_datagram`，VLESS UDP 带有多字节长度前缀帧）；mux_udp 三处传 `initial.as_deref()`。路由决策是（association, 目的地）级：首 datagram 定死该路由的 outbound。
- **dispatcher**：`connect_tcp_routed(inbound_tag, dial, route, source)`——`route` 进 RoutingContext 供规则匹配，`dial` 交出站拨号；无嗅探时两者同一目的地。UDP 侧 `open_udp` 解构 `udp_route` 三元组：路由上下文取 `route`，全部出站（freedom/reality/xudp/vless/dns/blackhole）拨 `dial`（core `DispatchLink` 对 QUIC 域命中同时换 route 与 dial，`routeOnly` 只换 route）。
- **配置面**：`InboundConfig.sniffing`（`deny_unknown_fields`）；`compile_sniffing` 接受 `quic`，对 `fakedns` / `fakedns+others`（无 FakeDNS 引擎时）、`bittorrent` 与未知值启动期响亮拒绝（`bittorrent` 是路由 protocol 值，不是 destOverride 拼写）。
- **别名映射**：`Sniffing::from_config` 把 `tls` / `https` / `ssl` 都映射到 tls 嗅探器、`http` 映射到 http，与 `compile_sniffing` 的别名口径一致（单测钉住）。
- **`domainsExcluded`**：前缀语法编译进 `Sniffing.domains_excluded`（`full:` / `domain:` / `regexp:` / `geosite:` / 裸串子串匹配），匹配对象是嗅探到的域或反查回的池域名；匹配判定在 `Sniffing::excluded`（对位 core `shouldOverride` 的 `ExcludeForDomain` 检查，`default.go:237`）。命中语义见 §4 差异表。

### 3.1 enabled gate 语义

gate 开关即 `enabled` 本身（`is_disabled()` 即 `!self.enabled`）。`enabled: true` + 空 `destOverride` 仍跑全部嗅探器并写 `protocol` 元数据（供 `protocol: ["bittorrent"]` 类路由规则使用），只是不替换目的地；元数据无条件写（见 §2）。

## 4. 与 xray-core 的行为差异

| 差异 | rs | core | 理由 |
|---|---|---|---|
| Vision 连接 | 不嗅探 | 嗅探解码后链路（等同效果） | rs 的 payload 在 Vision 帧解码前是密文，且响应头必须先于 wrap 写出，门控无法插入该时序；wire 效果差异为「Vision 入站不产生嗅探路由」 |
| mux 会话 | 仅对 New 帧首段载荷 seed-only 判定 | 跨帧持续缓冲整条链路 | rs 帧间不持有可窥读流；首帧判不出即放弃 |
| HTTP absolute-URI 路径 | 不嗅探（目标已含 Host 域名） | 同样命中 Host 头 | 目的等价：CONNECT/absolute-URI 的目标本身已是域名 |
| 非 UTF-8 SNI | 致命（放弃该嗅探器） | 携带原始字节继续 | rs 的 `Address::Domain` 是 String，无原始字节载体 |
| 未知 `destOverride` 值 | 启动期响亮拒绝 | 宽松接受（未知值无效） | 本仓配置面惯例：不静默忽略 |
| `domainsExcluded` 命中 | 反查相命中即整连接否决：不再跑载荷相，`protocol` 元数据不写；落池相的域命中同样不写 protocol | 排除只否决目的地替换（`shouldOverride` 返回 false），`content.Protocol` 已先按下发 protocol 写入 | rs 的相位在一个函数内就地决定 route/dial/protocol 三元组，没有 core「先写 protocol 再判 override」的两段式 |
| UDP 嗅探的输入面 | 仅用 handler 已持有的首个数据报（socks/dokodemo 先收首包、VLESS 取请求头后首帧、mux 取首帧） | sniff budget 内可持续从链路读后续数据报（`cachedReader.Cache` 循环） | rs 的 UDP 中继在 `open_udp` 时只拿到首包，后续数据报直接进中继，门控没有「继续读」的通道；首包完整的 QUIC Initial 与 ≥20 字节的 uTP ST_SYN 不受影响，仅不足 20 字节的碎片判 need-more 后放行 |

## 5. 测试

行为钉子：

- sniff 的 TLS/HTTP/BT/uTP/QUIC 判定与 QUIC 重组单测当前 NOT-RUN（当前树无对应入口）。
- `crates/xray-proxy/src/compile.rs`：destOverride 拼写接受/拒绝矩阵（`quic` 接受，`bittorrent` 与无引擎 `fakedns` 拒绝，未知值拒绝）。
- sniff 的 routing、bittorrent、quic e2e 当前 NOT-RUN（当前树无对应入口）。
