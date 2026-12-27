# 透明入站：dokodemo-door + TPROXY

> 行为对齐目标：xray-core v26.10.17（本地源码树 `xray-core-src/`）

## 1. 范围

网关入口：客户端不讲任何代理协议，iptables（REDIRECT / TPROXY）把流量导入 rs，rs 转发到原始目的地或改写目的地。

- **dokodemo-door TCP**：`rewrite` 基础模式（固定目的地）、透明模式双路径（`tproxy` = 原目的地即 LocalAddr；`redirect` = `SO_ORIGINAL_DST`）、环回检测、嗅探 / 路由 / `protocol` / `domainStrategy` 全套接线（与 socks / http 入站同构）、非 Linux 平台启动期拒绝。
- **透明 UDP**：listener `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR` 双设、每包 oob 解析原目的地、FakeUDP 透明回包（bind 原目的地 IP:port，`SO_REUSEADDR`/`SO_REUSEPORT`）、per-(client, destination) 会话表；`allowedNetwork` 双 JSON 形状（逗号串 / 数组）；redirect+UDP 编译期拒绝。
- **portMap**：`!followRedirect` 时按本地端口查表改写目的地（§2 / §4）。
- **MITM 模式与 frommitm 重加密**：`followRedirect` 且无 steering 时按 ClientHello SNI 改写目的地并终结 TLS；freedom 出站 `streamSettings.tls` 按 frommitm 语义重加密（§2）。
- **unix domain socket 入站**：dokodemo-door 与 socks 的 socket 路径入站（core `always.go` / `worker.go` 语义，§3）。
- 真实 TPROXY steering 验证见 §5（`scripts/tproxy-steering.sh` 自动化）。

范围外：`userLevel`（rs 无 policy 面）；dns outbound 劫持 + FakeDNS + DoH 组合；**eBPF 引导层**（触发条件：真实设备实测 TPROXY 分流成为吞吐瓶颈，或目标设备内核版本确认 ≥5.8；工具链 aya，决策写提交信息）。

## 2. core 语义基线（v26.10.17）

- **配置面**（`infra/conf/dokodemo.go`）：`dokodemo-door{network/allowedNetwork, address/rewriteAddress, port/rewritePort, portMap, followRedirect, userLevel}`——`network`/`address`/`port` 是别名，映射 allowedNetworks / rewriteAddress / rewritePort；入站协议名 `dokodemo-door`；**`followRedirect=true` 联动置 `sockopt.receiveOriginalDestAddress`**（`infra/conf/xray.go:207`），用户免配 sockopt。
- **TCP 原目的地**（`app/proxyman/inbound/worker.go:63-99`）：`sockopt.tproxy` 三拼写 off、redirect、tproxy（`infra/conf/transport_sockopt.go:85-92`）。取值：**tproxy 模式原目的地为 accepted 连接的 LocalAddr**（内核 TPROXY 把原始目的地址保留在本地 socket 上，无需 getsockopt）；**redirect 模式为 getsockopt(SO_ORIGINAL_DST=80)**（`transport/internet/tcp/sockopt_linux.go`，IPv6 按对端地址族选 IPPROTO_IPV6 level，GetsockoptIPv6MTUInfo 结构取 IP/port）。判定：取到后检查**环回**——目的地为自身监听地址即断连；监听任意地址时判据为同端口且 IP 属本机接口地址集（`worker.go:83-94`）。写入与报错：环回检查通过后写入 `session.Outbound.Target`；dokodemo `Process` 里 `followRedirect=true` 取 `ob.Target` 为目的地（`proxy/dokodemo/dokodemo.go:113-122`），取不到报 `unable to get destination`。
- **rewrite 模式**（followRedirect=false）：缺省目的地从 `conn.LocalAddr()` 补——address 缺省按 host 含 `.` 判 v4（127.0.0.1）否则 v6（::1）；port 缺省取本地端口（`dokodemo.go:85-111`）。
- **portMap**（`dokodemo.go:118-127`）：仅 `!FollowRedirect` 分支消费——键为 `conn.LocalAddr()` 的端口字符串（TCP 为 accepted 连接本地端口；UDP 为 listener 地址端口，core UDP 走同一 `Process`，`proxyman/inbound/worker.go:351`），在缺省合成**之后**无条件应用，故同时覆盖缺省回退与显式 `rewriteAddress`/`rewritePort`；值为 host:port 字符串、两段独立，空段保留合成侧。形状校验在配置期（`net.SplitHostPort`，`infra/conf/dokodemo.go:40-42`）；端口数字不校验——非数字端口到运行期 `strconv.Atoi` 才炸，core 隐患。
- **MITM 臂**（`dokodemo.go:113-132`）：仅 `FollowRedirect` 分支——先取 `outbounds[last].Target`（worker 仅在 `receiveOriginalDestAddress` 且提取成功时设置；plain listener 恒为空）命中则 `destinationOverridden=true` 跳过 TLS 臂；未命中且 conn 是 `tls.Interface`（入站 `security:tls` 终结，`transport/internet/tls/tls.go:18-23`）时读 `HandshakeContextServerName`（ClientHello SNI），非空则 `dest.Address` 设为 SNI 域名、ctx 挂 `MitmServerName`、`NegotiatedProtocol() != "h2"` 时挂 `MitmAlpn11=true`（无 ALPN 亦计 1.1）。端口保持 `settings.port`（未配则为 0，触发 `!dest.IsValid()`，每连接报 `unable to get destination`）。mitm 上下文的消费方是 freedom 出站 TLS 拨号（`transport/internet/tcp/dialer.go:34-72` 的 frommitm 语义，见下）。
- **frommitm 重加密**（`dialer.go:33-92`）：freedom 出站带 `streamSettings.tls` 时拨号后包 TLS 客户端。`serverName == "frommitm"`（大小写不敏感）时，SNI 用 mitm 上下文名（`WithOverrideName`；无显式名时缺省目的地域名 `WithDestination`）。`alpn` 单元素 `frommitm` 时，展开为 `mitmAlpn11 ? ["http/1.1"] : ["h2", "http/1.1"]`（core `GetTLSConfig` 对空 alpn 也缺省这对），协商结果非 h2 且 inbound 谈了 h2 时连接报错（`dialer.go:88-91`）。`verifyPeerCertByName` 含 `frommitm` 时，标记项替换为 mitm 名及其父域链（swap 到首、截断、append 链、reverse：校验顺序父域优先），对每个候选名做 x509 验证首个成功即通过（core `RandCarrier.verifyPeerCertByName` + `InsecureSkipVerify`），全失败报 `MITM freedom RAW TLS: failed to verify Domain Fronting certificate from <sni>`；多元素 alpn 含 frommitm 配置期拒绝（`transport_security.go:345-348`）。信任锚为系统根（`disableSystemRoot` 可关）与 `certificates`（`usage: "authority"` 钉上游 CA）。
- **core plain-freedom MITM 的响应腿缺陷**：freedom 不带 tlsSettings 时，core 的 MITM 链请求腿正常（SNI 改写 + 明文载荷到达目的地）但响应腿不交付——freedom 报 `remote error: tls: unexpected message` 或静默 EOF，回程字节未走入站 TLS 层；完整链（freedom `serverName/alpn/verifyPeerCertByName` frommitm 重加密）畅通。MITM 的本意配置即带 frommitm 出站；rs 在 plain freedom 下回程经入站 TLS 层正确交付（见 §4）。
- **UDP**：listener 按 sockopt 设 `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR`/`IPV6_RECVORIGDSTADDR`（双设，都失败才报错，`transport/internet/sockopt_linux.go`）；每包 `ReadMsgUDP` 读 oob，`RetrieveOriginalDest` 解析 cmsg——v4：port=Data[2:4]、IP=Data[4:8]；v6：port=Data[2:4]、IP=Data[8:24]（`transport/internet/udp/hub_linux.go`）。透明回包用 FakeUDP socket（AF_INET/6 SOCK_DGRAM + `IP_TRANSPARENT` + `SO_REUSEADDR` + `SO_REUSEPORT` + `SO_MARK`（非零时）+ bind 原目的地 IP:port），以原目的地身份回包；非透明 rewrite 模式直接从入站 conn 回（`proxy/dokodemo/fakeudp_linux.go`）。mark 来自入站 `sockopt.mark`。

## 3. rs 实现

- **`crates/xray-proxy/src/config/inbound.rs`**：`TproxyMode { Off, Redirect, Tproxy }`（rs 旋钮在 dokodemo settings 级，差异见 §4）+ `DokodemoSettings`（`deny_unknown_fields`——`userLevel` 等未实现键解析期拒绝；别名 alias 解析 `network`/`address`/`port`；`portMap` 为合法键）。
- **`crates/xray-proxy/src/compile.rs`**：`compile_dokodemo`——settings 解析校验、`allowedNetwork` 值域 ⊆ {tcp, udp}（未知值响亮拒绝）、MITM 条件校验（见下 `followRedirect && tproxy==Off` 项）、非 Linux 平台拒绝透明配置（validate 与启动同路径）、listen 地址可解析（handler 环回判定依赖）。
- **`crates/xray-transport/src/tcp.rs`**：`TcpServer::bind_transparent`（`IP_TRANSPARENT`，非 off 两模式都设——对齐 core applyInboundSocketOptions）+ `original_destination`（`SO_ORIGINAL_DST=80`，地址族 level 跟随对端——core GetOriginalDestination parity）。
- **`crates/xray-proxy/src/handler/dokodemo.rs`**：`DokodemoInbound`——`resolve_destination`（rewrite 合成矩阵 + 透明前提检查）、`is_loopback`（未指定监听 = 同端口 + loopback / 本机接口 IP；具体监听 = 全等）、`handle_connection`（`sniff_tcp` → `connect_tcp_routed` → `relay_and_attribute`，与 socks 同构）；`local_interface_ips`（getifaddrs 构造期采样一次）。
- **`crates/xray-proxy/src/inbound.rs`**：`InboundConnection.original_dest`（accept 层提取的原目的地载体）+ `init` 经 `InboundProtocol::of` 分派（`protocol.rs` 持有 `"dokodemo-door"` 字面量映射）。
- **`crates/xray-proxy/src/server.rs`**：`CompiledInbound.dokodemo` 承载 settings、透明 listener bind（`tproxy` 非 off 时 `bind_transparent`）、accept 层 `SO_ORIGINAL_DST` 提取（redirect 模式；upgrade 前、连接原始 fd 上取）经 `AcceptLoopParams.extract_original_dest` 传入 accept loop。
- **嗅探接线**：dokodemo 入站与 socks/http 同构消费嗅探 / 路由全套——透明流量的域名恢复只靠嗅探（SNI/Host），路由 `protocol` / `domainStrategy` / DNS 解析自动生效。
- **`crates/xray-transport/src/udp_transparent.rs`**：`parse_original_dest`（纯函数 cmsg 解析，全平台编译可测：LP64 cmsghdr 16B 头 + level/type + 载荷；v4 = SOL_IP/type 20 → `sockaddr_in`，v6 = SOL_IPV6/type 74 → `sockaddr_in6`，port 大端——core `RetrieveOriginalDest` 字节级 parity）+ `TransparentUdpListener`（socket2 `IP_TRANSPARENT` + 双 `RECVORIGDSTADDR` setsockopt，都失败才报错；AsyncFd + `recvmsg` 收包路径，返回 `(len, sender, original)`）+ `fake_udp_socket`（FakeUDP 回包 socket：`IP_TRANSPARENT` + `SO_REUSEADDR` + `SO_REUSEPORT` + bind 原目的地 IP:port；仅发送不接收）。
- **`crates/xray-proxy/src/config/inbound.rs`（UDP）**：`DokodemoNetworks`——`allowedNetwork`/`network` 双 JSON 形状（逗号分隔串或数组），trim 与小写归一；空缺省为 tcp-only（core 默认 `network: "tcp"` parity）；`wants()` 供编译期与接线两侧判定。
- **`crates/xray-proxy/src/compile.rs`（UDP）**：redirect + UDP + followRedirect 编译期拒绝（nat-REDIRECT 隐藏 UDP 原目的地且无 `SO_ORIGINAL_DST` 可读，core 会运行期每包失败——rs 前置到编译期）；非 Linux 透明拒绝覆盖 UDP。
- **`crates/xray-proxy/src/compile.rs`（portMap）**：`portMap` 值校验——形状走 `config::split_host_port`（镜像 Go `SplitHostPort`：缺冒号/多冒号/括号不闭合拒绝，空 host/空 port 合法）+ 键须数字端口 + 端口数字且 u16 范围非零（core 只查形状，非数字/越界端口运行期 `Must2(Atoi)` 才炸——rs 前置到编译期，差异见 §4）。
- **`crates/xray-proxy/src/handler/dokodemo.rs`（portMap）**：`resolve_destination` rewrite 分支在合成后查 `port_map[本地端口字符串]`，命中按段覆盖（空 host/空 port 保留合成侧）；防御性错误路径（不经 compile 构造的 handler 不 panic）。TCP 与 UDP（Plain listener 的固定目的地合成）共用同一入口。
- **`crates/xray-tls`（MITM）**：服务端握手把 ClientHello SNI 带上流——`tls_server::handshake` 提取 `hello.server_name()`，`TlsStream::new_server` 增参与 `server_name()` 访问器（与既有 `alpn_protocol()` 对位；core 的对位面是 `tls.Interface` 的 `HandshakeContextServerName` / `NegotiatedProtocol`）。
- **`crates/xray-proxy/src/inbound.rs`（MITM）**：`InboundConnection.tls_info: Option<TlsHandshakeInfo { server_name, alpn }>`——accept 层 TLS 升级产出，其余入站忽略。
- **`crates/xray-proxy/src/server.rs`（MITM）**：`apply_inbound_upgrade` 返回 `(stream, tls_info)` 二元组，TLS 臂从终结后的流读取 SNI/ALPN 填充（ws/httpupgrade 内层升级不变）。
- **`crates/xray-proxy/src/dispatcher.rs`（MITM）**：`MitmContext { server_name, alpn11 }`（core `session.ContextWithMitmServerName/ContextWithMitmAlpn11` 对位）+ `connect_tcp_routed` 的 `mitm` 参数贯通到 freedom `connect_tcp` 消费（上下文对路由不可见，core 同构——它挂 ctx 不挂 Target）。
- **`crates/xray-proxy/src/compile.rs`（MITM）**：`followRedirect && tproxy==Off` 走 MITM 模式——要求 `streamSettings.security=tls` 且 `settings.port ≠ 0`（core 每连接 `unable to get destination` 的死配置前置到启动期），并拒绝 udp network（数据报没有 TLS 握手）；非 Linux 平台的透明判定按 `tproxy != Off`（MITM 走 plain listener，跨平台）。
- **`crates/xray-proxy/src/handler/dokodemo.rs`（MITM）**：`resolve_destination` followRedirect 分支三分——TPROXY 用 local_addr、REDIRECT 用 SO_ORIGINAL_DST、Off（MITM）无 steering；steered 未命中统一落 TLS 臂（含 REDIRECT 提取失败的角点，core `outbounds[0].Target` 为空同构）：SNI 域名 + `settings.port` 合成目的地并产出 `MitmContext`（`alpn11 = negotiated != "h2"`）；无 TLS/无 SNI 报 core 同文 `unable to get destination`；steered 命中（`destinationOverridden`）跳过 TLS 臂。UDP 透明路径走 per-datagram 直查（数据报无 TLS 臂），缺 oob 丢包。`resolve_destination` 返回 `(Destination, Option<MitmContext>)`。
- **`crates/xray-tls`（frommitm）**：`TlsClientConfig.with_verify_by_names`——按候选名逐一验证链（首个成功即接受，core `RandCarrier.verifyPeerCertByName` 对位），错误报 core 同文 `peer cert is invalid (against root CAs and verifyPeerCertByName)`。
- **`crates/xray-proxy/src/config/stream.rs`（frommitm）**：`TlsSettings.verifyPeerCertByName`——原样字符串，逗号分隔 trim 空段跳过，编译面解析。
- **`crates/xray-proxy/src/handler/tls.rs`（frommitm）**：`is_from_mitm` / `expand_mitm_verify_names`（core dialer.go:43-64 的 swap+截断+父域链+reverse 移植）/ `expand_mitm_alpn`（单 frommitm 按 alpn11 展开；空配置缺省 h2+http/1.1 对）。
- **`crates/xray-proxy/src/handler/direct.rs`（frommitm）**：`DirectConfig.tls: Option<FreedomTls>`。`compile_freedom_tls` 读 freedom `streamSettings.tls`：仅接受 `network=tcp` 且 `security=tls`，ws/reality 等响亮拒绝；多元素 alpn 含 frommitm 拒绝；信任锚为内置根（`disableSystemRoot` 可关）与配置证书。`FreedomTls::wrap` 在 `connect_tcp` 的裸拨号上握手（peer 地址在包装前捕获供 final-rule 复查），frommitm 三键语义如 §2；`DirectTcp::Connected` 为 `Box<dyn AsyncStream>`。UDP 面无 TLS（core UDP dialer 同）。inbound 侧 `verifyPeerCertByName` 响亮拒绝（rs 入站无客户端证书校验面）。vless 出站的 TLS 面不消费 mitm 上下文（core 会；见 §4 范围说明，freedom 是 MITM 链的本意出站）。
- **unix domain socket 入站（core `app/proxyman/inbound/always.go:105-115` + `worker.go:469-544`）**：
  - **core 语义**：`listen` 为 socket 路径 + 无 `port`（`PortList == nil`）且 proxy 网络含 UNIX → `dsWorker`；dokodemo 的 `Network()` 在 AllowedNetworks 含 TCP 时自动追加 UNIX（socks 只报 TCP → core 的 socks-unix 静默不建 worker）；`Process` 对 UNIX 转 TCP 处理，`SplitHostPort(socket 路径)` 失败 → rewrite 缺省地址 `localhost`、端口保持 `settings.port`；`net.Listen("unix")` 默认 `unlinkOnClose` → 关闭删文件。
  - `config.rs`：`InboundConfig.port` 允许缺省（`#[serde(default)]`）+ `is_unix_socket()`（port == 0 且 listen 非空且不是 IP 字面量——相对路径 `xray.sock` 亦成立，`localhost` 亦然；core 把 listen 值直接当 socket 路径，故不能用「含 `/`」这种形状启发）。
  - `compile.rs`：`compile_unix_socket`——非 IP 字面量 + port≠0 拒绝（unix 不带端口）；支持 dokodemo-door/socks（其余协议拒绝）；dokodemo unix 拒 `network` 含 udp（数据报 unix 不做）、拒 `settings.port` 缺省（无本地端口回退，core 每连接死于 port-0——fail-fast 前置）；`compile_inbound`/`DokodemoInbound::new` 的 address:port 解析对 unix 分支跳过（listen_addr 用未指定占位——环回防线天然不命中，与 core 同构）。
  - `server.rs`：`spawn_unix_accept_loop`——`UnixListener` accept 进同一 admission/stats/upgrade 管线（`apply_inbound_upgrade` 输入为 `Box<dyn AsyncStream>`，TCP 循环同管线）；`source` 用未指定地址占位（unix 无 IP 表示）、`local_addr: None`（dokodemo unix rewrite 的信号）；连接上限/backoff 与 TCP 循环同款；shutdown 时 `unlink` socket 文件。
  - `handler/dokodemo.rs`：`resolve_destination` rewrite 分支对 `local_addr: None`（unix）按 core 语义缺省——地址 `localhost`、端口 `settings.port`（compile 保证已设）；portMap 不查表（无本地端口键，core 空键同构）。
- **`crates/xray-proxy/src/handler/dokodemo.rs`（UDP）**：`serve_udp`——会话表 `UdpSessionTable<(client, destination), RouteHandle>`（core udpWorker `connID` parity）+ sweep tick + 路由任务与 socks 同构（`open_udp` per_packet=false）；`udp_destination`——透明模式每包取 oob 原目的地 + 环回守卫复用 `resolve_destination`，rewrite 模式固定合成目的地；回包 `ReplyEnd`——透明 tproxy 模式 per-session FakeUDP socket（以原目的地身份回包），rewrite 模式从入站 listener socket 回（core PacketConn 直回 parity）；缺失 oob / 环回命中丢包。
- **`crates/xray-proxy/src/server.rs`（UDP）**：udp-scope dokodemo 绑 UDP listener（透明 bind 或普通 bind，与 TCP 同 addr:port）→ `serve_udp` 任务入 `InboundRuntime`（shutdown 收口）；udp-only dokodemo 不绑 TCP listener。

## 4. 与 xray-core 的行为差异

| 差异 | rs | core | 理由 |
|---|---|---|---|
| 旋钮位置 | dokodemo settings 内 `tproxy` 键 | `streamSettings.sockopt.tproxy` | dokodemo-door 不接受 `streamSettings.sockopt` |
| 未知 `tproxy` 拼写 | 解析期拒绝 | 静默回落 off | 本仓配置面惯例：不静默忽略 |
| `followRedirect` 且无 tproxy（MITM 模式） | 编译期放行，要求 `security: tls` + `settings.port ≠ 0`，udp network 拒绝 | 合法配置；port 缺省时每连接 `unable to get destination` | fail-fast：死配置启动即报；udp 在 MITM 模式下必死（数据报无 TLS 握手），前置拒绝 |
| 非 TCP `allowedNetwork` 值 | 未知值解析期拒绝（值 ⊆ {tcp, udp}） | 合法（`tcp,udp` 常见） | 未实现值响亮拒绝优于静默丢包 |
| redirect + UDP | 编译期拒绝 | 运行期每包失败（无原目的地） | nat-REDIRECT 无 UDP 原目的地可恢复；fail-fast 惯例 |
| FakeUDP socket 粒度 | per-(client, destination) 会话，随会话表条目生灭 | per-目的地缓存（`conns map`） | 观察等价（都 bind 同一原目的地地址 + REUSEPORT）；会话粒度生命周期简单 |
| `SO_MARK` | 不设（rs 无 sockopt.mark 配置面） | 入站 `sockopt.mark` 非零时设置 | 部署侧需以 ip rule / iptables 显式豁免 rs 自发流量（见 §5）；mark 配置面不在本文范围 |
| 非 Linux 平台透明配置 | 编译期拒绝 | 平台 sockopt 不生效 | 透明 socket 语义绑定 Linux；rewrite 模式跨平台可用 |
| 环回检测的本机 IP 集 | 构造期 getifaddrs 采样一次 | `IsLocal` 接口地址集 + 1 分钟刷新缓存 | 接口地址变化罕见；采样重启生效，防代理自拨环足够 |
| 裸 IPv6 listen | `format!("{}:{}")` 拼接要求 `"[\::1]"` 方括号形式 | 接受 `"::"` / `"2001:db8::1"` 裸地址 | 既有 listen 解析行为（全部入站共有，非 dokodemo 特有）；属后续 listen 解析修复项 |
| `userLevel` | 解析期拒绝（deny_unknown_fields） | 合法 | 未实现键响亮拒绝（本仓惯例）；userLevel 随 policy 面另行设计。`portMap` 见下方两行 |
| portMap 值的端口数字校验 | 编译期拒绝（数字 + u16 范围非零；键须数字端口） | 配置期只查 `SplitHostPort` 形状，非数字/越界端口到运行期 `common.Must2(strconv.Atoi)` 才 panic | fail-fast：core 隐患形态，rs 拒绝在启动 |
| portMap 应用位置 | `resolve_destination` rewrite 分支合成后查表（TCP accepted LocalAddr / UDP Plain listener 同一入口） | `Process` 内 `conn.LocalAddr()` 端口查表（TCP/UDP 同函数） | 语义同构：键 = 本地端口、合成后覆盖、空段保留、仅 `!followRedirect` 消费 |
| MITM 响应腿（plain freedom，无 frommitm） | 完整可用——回程经入站 TLS 层交付 | 缺陷：freedom 报 `remote error: tls: unexpected message` 或静默 EOF，响应未走 TLS 层 | core 的本意配置是 freedom frommitm 重加密，parity 按该配置取平 |
| freedom streamSettings 面 | 仅 `network=tcp` + `security=tls`（ws/httpupgrade/reality 响亮拒绝） | 通用 transport dialer（ws 等均可用；reality 亦可） | MITM 链的本意出站是裸 TCP+TLS；其余组合待需求出现再扩展 |
| freedom TLS 的 alpn 缺省 | 空 → `h2`+`http/1.1`（core `GetTLSConfig` 对位） | 同 | vless 出站的既有缺省是「不发 ALPN」（transport 决定）；freedom 面按 core dialer 语义对齐 |
| verifyPeerCertByName 的服务端语义 | 入站响亮拒绝 | 合法（mTLS 面） | rs 入站无客户端证书校验面；出站面支持 |
| unix 入站的协议面 | dokodemo（rewrite/MITM）+ socks（socks-unix 为 rs 扩展） | 仅 dokodemo——其 `Network()` 自动追加 UNIX；socks 的 unix 入站静默无 worker（配置不报错也不监听） | rs 显式拒绝非支持协议，socks-unix 可用是超集；core 行为按 `always.go` 判据取平 |
| unix dokodemo 的 `settings.port` 缺省 | 编译期拒绝（无本地端口回退） | 每连接死于 port-0 目的地（`unable to get destination`） | fail-fast |
| unix dokodemo 的 `network` 缺省 | 空 network = 仅 TCP（`DokodemoNetworks::wants` 对空列表只认 tcp，与 core 的 `network: "tcp"` 默认同效） | 空 AllowedNetworks 不含 TCP → `Network()` 无 UNIX → 不建 worker（静默无监听） | parity 配置显式写 `"network": "tcp"`；差异仅出现在「显式省略 network」的配置上，效果是 rs 可服务而 core 静默无监听 |
| routing / sniffing 语义 | 与 socks/http 入站完全同构 | 同构 | 一致性，无差异 |

## 5. 行为钉子（测试）与 steering 复现

- 端到端测试当前 NOT-RUN（当前树无 dokodemo、unix socket 与 tproxy steering 的 e2e 入口）；透明 steering 由 `scripts/tproxy-steering.sh` 单独驱动。
- 单测：`crates/xray-transport/src/udp_transparent.rs`（cmsg 字节级矩阵）、`crates/xray-proxy/src/compile.rs`（network 值域、redirect+UDP 拒绝、透明 Linux-only、portMap 坏值、MITM 配置门控）、`crates/xray-proxy/src/handler/dokodemo.rs`（UDP 目的地矩阵、portMap 改写矩阵、MITM 分支矩阵、unix 缺省合成）、`crates/xray-tls`（SNI/ALPN 上流、verify_by_names）；network 双形状与归一当前 NOT-RUN。
- 测试配置注记：两侧 freedom 默认 final rule（私网黑洞）覆盖 dokodemo-door 入站，故测试配置的 freedom 出站均带 `finalRules` 放行 127.0.0.0/8（与 core 侧适配同构）。

透明 steering 的真实网络验证需要 Linux 与 root 权限：`SO_ORIGINAL_DST` / RECVORIGDSTADDR 提取无法在无特权环境驱动（目的地合成、环回判定与 cmsg 解析已有单测覆盖）。自动化入口为 `scripts/tproxy-steering.sh`（三命名空间拓扑，`setup|verify|cleanup|all|dry-run`），iptables/nft 规则、拓扑与观察点以脚本为准。rs 自发流量需豁免 steering 规则（rs 无 SO_MARK，见 §4）。性能与验收阈值由性能基线断言承载。
