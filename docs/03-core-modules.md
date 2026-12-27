# 核心模块地图

> 模块地图文档（crate × 模块职责索引，不含 API 签名）

本文档只回答「每个 crate 有哪些模块、各管什么」。类型与函数级细节以 rustdoc（`cargo doc --open`）为准。

## 0. 总览

| Crate | 一句话职责 | 模块（`crates/<crate>/src`） |
|-------|-----------|--------|
| xray-crypto | 密码学原语 | `aead.rs`、`block.rs`、`ecdh.rs`、`sign.rs`、`hkdf.rs`、`hmac.rs`、`mlkem.rs`、`mldsa.rs`、`verify.rs` |
| xray-tls | 自研 TLS 1.3 栈 | `record.rs`、`handshake.rs`、`builder.rs`、`extensions.rs`、`crypto_record.rs`、`tls13*.rs`、`hybrid.rs`、`fingerprint/`、`sniff.rs`、`x509/`、`tls_client.rs`、`tls_server.rs` |
| xray-reality | REALITY 协议 | `auth.rs`、`cert.rs`、`client.rs`、`server.rs`、`handshake.rs`、`server_handshake.rs`、`target_handshake.rs`、`transport.rs`、`fallback.rs`、`config.rs` |
| xray-transport | 传输与双向 relay | `tcp.rs`、`udp.rs`、`udp_transparent.rs`、`http_head.rs`、`websocket.rs`、`httpupgrade.rs`、`xhttp/`、`relay.rs`、`prefixed.rs` |
| xray-vless | VLESS 协议 | `protocol.rs`、`ingress.rs`、`addons.rs`、`mux.rs`、`udp.rs` |
| xray-proxy | 代理框架、handler、路由、嗅探、DNS 与控制面 | `compile.rs`、`inbound.rs`、`outbound.rs`、`dispatcher.rs`、`protocol.rs`、`final_rule.rs`、`matcher/`、`router/`、`geodata.rs`、`sniff.rs` + `sniff/`、`dns.rs` + `dns/`、`fakedns.rs`、`server.rs`、`config/`、`stats/`（含 `grpc_stats`、`stats_proto`）、`api.rs`、`status.rs`、`handler/`（含 `handler/vision/`） |
| xray-bin | 可执行入口与编排 | `main.rs`、`config.rs`、`genconfig.rs`、`share.rs`、`import.rs`、`explain.rs`、`inspect.rs`、`doctor.rs`、`status.rs`、`output.rs` |

各 crate 另有私有 `error.rs`（定义并重导出该 crate 的错误类型），表中不重复列出；跨层错误聚合内联在 xray-proxy 的 `error.rs`（`LayerError`）。

## 1. xray-crypto

- `aead.rs` — AEAD（AES-128/256-GCM、ChaCha20-Poly1305），含 detached slice 原语、CPU 加速探测与套件优选
- `block.rs` — AES-128 单块加密（`Aes128BlockCipher`；仅供 QUIC 嗅探头部保护掩码使用，不暴露通用 ECB）
- `ecdh.rs` — X25519 密钥交换（一次性/可复用 secret、共享密钥）
- `sign.rs` — Ed25519 签名
- `hkdf.rs` / `hmac.rs` — HKDF-SHA256、HMAC-SHA256/SHA512（REALITY 临时证书签名用 HMAC-SHA512）
- `mlkem.rs` — ML-KEM-768（RustCrypto `ml-kem` 绑定；与 X25519 的组合 share 布局在 xray-tls `hybrid.rs`）
- `mldsa.rs` — ML-DSA-65（RustCrypto `ml-dsa`，seed keygen + 确定性签名）
- `verify.rs` — RSA PKCS#1 v1.5 / RSA-PSS、ECDSA P-256/P-384 验签（标准 TLS 证书链验证）

## 2. xray-tls

自研 TLS 1.3 栈（不依赖 rustls/ring/aws-lc-rs），含 Chrome/Firefox/Safari 浏览器预设指纹模拟。

- 消息层：`record.rs`（TLS 记录）、`handshake.rs`（ClientHello/ServerHello 解析）、`builder.rs`（带指纹的 ClientHello 构建，含 GREASE 与可选委托凭证）、`extensions.rs`（扩展解析/构造）
- 记录层加解密：`crypto_record.rs`（加密/解密器，含原地写变体）
- TLS 1.3：`tls13_key_schedule.rs`（密钥调度）、`tls13_client.rs` / `tls13_server.rs`（两侧握手状态机）、`tls13_handshake.rs` / `tls13_common.rs`（握手消息结构与公共件）
- 混合密钥交换：`hybrid.rs`（X25519MLKEM768 share 布局与组合）
- 标准客户端/服务端：`tls_client.rs`（证书链验证 + 主机名校验 + `CertificateVerify` 验签 + ALPN）、`tls_server.rs`（标准 TLS 1.3 服务端握手；入站终结与 dokodemo MITM 消费）
- X.509：`x509/`（DER/TLV 解析、链构建、SAN 主机名匹配、信任源，Go `crypto/x509` 语义）
- `sniff.rs` — TLS 线级标记（Vision 内层 TLS 检测的单一归属）
- `fingerprint/` — 浏览器指纹预设（chrome_133 / firefox_148 / safari_26_3，对齐 pinned utls `Hello*_Auto` 目标，字节级金标比对见 `crates/xray-tls/tests/fingerprint_golden.rs`）

## 3. xray-reality

REALITY 协议全套——认证、握手编排、加密传输、回落（分流表 + 限速）与真实证书路径（报错断连）。

- `auth.rs` — AuthKey 派生与 SessionId 加解密
- `client.rs` / `server.rs` — 客户端握手会话、服务端验证与 ServerHello 生成
- `handshake.rs` — `RealityConnector` 客户端连接编排；`HandshakeResult`（`Success` / `RealCertificate`（报错断连）/ `Failed`）
- `server_handshake.rs` — 服务端握手执行体 `establish_reality_session`：首记录读取（10s 预算，有意收紧于 xray-core 无超时）、ClientHello 校验、混合密钥选择、TLS 1.3 server flight 与临时证书；认证前任何失败镜像到回落目标（MirrorConn），`HandshakeMeta`（SNI）供认证后回落分流使用（与 handshake.rs 并排读协议两半）
- `target_handshake.rs` — 严格目标站握手仿真（`strictTargetHandshake`：探测目标的 ServerHello、CCS 与记录布局，按其构造我方握手）
- `transport.rs` — `RealityTransport<S>` TLS 1.3 记录级加密传输，含原地加解密与按方向 raw copy（供 Vision 直通）
- `cert.rs` — 临时证书（Ed25519 公钥 + HMAC-SHA512 尾；可选 ML-DSA-65 签名扩展）
- `fallback.rs` — FallbackHandler / FallbackRouter：回落转发、SNI/ALPN/path 分流表、PROXY 头（xver）、`limitFallbackUpload`/`limitFallbackDownload` 令牌桶限速
- `config.rs` — RealityConfig / RealityClientConfig

## 4. xray-transport

具体传输类型与带统计的双向 relay；不抽象统一传输 trait。

- `tcp.rs` — TCP 监听与 accept 侧 socket 选项（`TCP_NODELAY` + keepalive）、透明绑定与 `SO_ORIGINAL_DST`；不出站拨号，outbound handler 各自建连并只设 `TCP_NODELAY`
- `udp.rs` — UDP socket、会话视图与会话表（闲置淘汰）
- `http_head.rs` — HTTP/1.1 头解析唯一归属：帧定界（`\r\n\r\n`）、语法（请求/状态行 + 头字段，名字保留原大小写、查找不区分大小写）、字节预算参数化；WebSocket/HTTPUpgrade 握手与 xray-proxy 的 HTTP 入站、控制面 API 共用，各消费方显式传入自己的预算（握手 16 KiB、代理入站 16 KiB、API 8 KiB+5s）
- `websocket.rs` / `httpupgrade.rs` — WebSocket（RFC 6455）与 HTTPUpgrade 传输
- `xhttp/` — XHTTP（splithttp）数据面（h1/h2 会话、padding、发送队列与 `downloadSettings` 下行拨号）
- `udp_transparent.rs` — 透明 UDP listener（IP_TRANSPARENT + 原目的地 cmsg 解析）与 FakeUDP 回包 socket
- `prefixed.rs` — 预读前缀回放流（已消费字节的回放适配：HTTP 入站管线字节与 gRPC h2c 前导共用）
- `relay.rs` — 双向 relay（统计/超时；限速在 xray-reality::fallback）

## 5. xray-vless

- `protocol.rs` — VLESS v0 请求/响应结构与 Address/Destination/Command/UUID（`Destination` = 解析后的地址 + 端口，贯穿 VLESS 头、mux New 帧与出站；含 `command=Mux` 不写地址/端口的分支）
- `ingress.rs` — 服务端请求入口：读流 + 分帧 + 解析 + 认证（`accept_request`），以及账号模型 `Client`/`ClientTable` 与 `VlessDestination`；plain VLESS 与 REALITY 两个入站共用，响应头由调用方写入
- `addons.rs` — addon protobuf 编解码（Flow/Seed；`xtls-rprx-vision` 常量在此）
- `mux.rs` — mux.cool 帧编解码（`MuxTarget { network, destination: Destination }`）
- `udp.rs` — VLESS UDP 数据报分帧

## 6. xray-proxy

- 框架：`compile.rs`（`Config::compile()` → `CompiledConfig`：配置校验、账号表、REALITY server 与回落表、Dispatcher；run 与 CLI `validate` 共用；`Config::validate_detailed()` 返回段级 `Vec<ConfigIssue>`——共享 `compile_inbound` helper 保证两入口不漂移）、`inbound.rs`（InboundHandler trait 与注册表）、`outbound.rs`（仅 re-export xray-vless 的 `Destination`，保持 `crate::outbound::Destination` 路径）、`dispatcher.rs`（出站表：freedom/blackhole/vless-reality 与 mux 接线；`Dispatcher::explain_route` 为选路解释决策器）、`server.rs`（ProxyServer；`explain_route` 转发到 dispatcher，暴露运行实例解释入口）、`config/`（JSON 配置，按 inbound/outbound/stream/dns/routing 分模块）
- 模式匹配：`matcher/`（`mod.rs` 域名模式的编译与归一化共享入口，`domain.rs` 域名 trie 与 GeoSite 索引，`ip.rs` IP 模式与 CIDR 索引，`geo.rs` geo 资产加载与磁盘缓存）——路由、DNS 与 freedom finalRule 的共用底座；`geodata.rs`（v2ray `.dat` protobuf 子集解码，按段惰性解码）
- 路由：`router/`（`mod.rs` 规则编译、维度求值（`RuleDimension` 表试行）、选路与 explain 追踪；端口/network 规则）
- 协议词汇：`protocol.rs` — `InboundProtocol` 枚举与入站派生判断的单一归属；`config/outbound.rs` — `OutboundProtocol` 枚举是出站 `protocol` 配置词汇的单一归属（explain 家族另由 `dispatcher.rs` 的 `OutboundRef::family_name` 产出）
- 嗅探：`sniff.rs` + `sniff/`（`quic.rs`）— 入站嗅探门控与 TLS/HTTP/BT/uTP/QUIC 嗅探器、FakeDNS 三相、UDP 首包路由
- DNS：`dns.rs` + `dns/`（wire 编解码）— DNS 解析模块、freedom domainStrategy 与 DoH 上游；`fakedns.rs` — FakeDNS 引擎
- `handler/` — 入站 socks / http / vless / reality（REALITY 服务端握手在 `xray-reality::server_handshake`，proxy 侧按连接两相拆为 `reality/fallback_demux.rs` 回落分流表执行体与 `reality/vless.rs` 认证后服务，模块根 `reality.rs` 持有入站状态）；出站 direct / `reality/outbound` / vless_outbound（含 VLESS 响应头成帧 `VlessResponseLayer`，供两个出站共用）；复用 mux_common / mux_inbound / mux_outbound / mux_udp（mux 隧道上的 UDP 会话转发）；dokodemo（透明入站目的地恢复、portMap、unix 入站与 MITM 上下文）；dns_outbound（`protocol:"dns"` 出站就地终结 DNS 查询）；tls（入站标准 TLS 终结与 MITM 上下文标记）；xudp / xudp_registry（XUDP 会话关联、全局注册与过期）；timeouts（握手/空闲/出站建立超时常量与策略）；udp_datagram（VLESS UDP 数据报成帧与泵，freedom 拨号在 direct.rs）；flow（Vision flow 路由与账号校验）；session（认证后共享服务路径：在线统计、UDP/mux/TCP 分发，vless 与 reality 两个入站共用）；traffic（TCP relay 与流量记账的汇合点，三个 TCP 入站共用）。路由策略类 freedom 最终规则在 crate 根 `final_rule.rs`（不触连接）
- Vision：`handler/vision/`（`mod.rs` 连接共享状态与 padding 策略，`codec.rs` 帧编解码读写两侧，`filter.rs` 内层 TLS 检测状态机；TLS 线级标记单一归属 `xray-tls::sniff`）；服务端路由在 `handler/flow.rs`，客户端包装在 `handler/reality/outbound.rs`
- 控制面：`stats/`（`mod.rs` 计数器注册表 + `online.rs` 在线 IP 表，xray 兼容命名计数器与进程内快照计数器的分工见模块头注释）、`api.rs`（`api.listen` 上的 HTTP/1.1 JSON 端点与 `/status`、`/readyz`）、`status.rs`（运行状态快照：生命周期、连接计数与已结算 inbound 流量聚合，供 `GET /status` 与 `xun status` 使用）、`stats/grpc_stats.rs` + `stats/stats_proto.rs`（`stats/` 内私有子模块，gRPC StatsService wire 面，protobuf wire 原语由 geodata 共用）

## 7. xray-bin

- `main.rs` — clap CLI 子命令（run/validate/genkey/genconfig/import/explain/config/doctor/status/version）与全局 `-c`/`--log-level`
- `config.rs` — 顶层 JSON 配置的加载与校验
- `genconfig.rs` — 交互式/参数式配置生成、密钥生成、分享链接（VLESS + REALITY，含 `pqv` 后量子验证密钥）；`--public-port` 分离监听与客户端端口，非交互覆盖需 `--force`，交互确认覆盖
- `share.rs` — VLESS 分享链接（`vless://`）编解码的单一归属：参数常量、解析与序列化、展开为客户端配置；未实现的传输/参数按名拒绝
- `import.rs` — `import` 子命令：分享链接 → 客户端配置，经 `Config::compile()` 校验后输出 JSON；既有输出需 `--force`
- `explain.rs` — `explain` 子命令：选路决策解释的输入解析与渲染（文本与 JSON 两形，JSON 键集由测试钉住）
- `inspect.rs` — 配置诊断：`validate`（`--json`/`--strict`/`--compat`、字段路径与提示、兼容性分类）、`config show`（归一化与脱敏来源）、`config diff`（语义差异）与 `doctor` 复用的脱敏报告
- `doctor.rs` — `doctor` 子命令：只读检查配置文件可读/权限/有效性、环境与 geo 资产目录依赖并汇总建议，非健康时非零退出
- `status.rs` — `status` 子命令：从 `-c` 配置读取 `api.listen`，仅查询本机回环地址的 `GET /status`，人类可读或 `--json`（失败时 `--json` 输出 `{"error":...}`）
- `output.rs` — `genconfig`/`import` 共用的文件输出：先检查目标，以同目录临时文件与 hard link 备份替换，单文件替换原子、多文件失败尽力回滚且不承诺事务；Unix 输出收紧 `0600`，Windows 继承父目录 ACL

## 8. VLESS over REALITY 端到端流程

以 `xun` 同时作客户端与服务器为例（端到端测试见 `crates/xray-bin/tests/`）：

```text
SOCKS5 客户端 ──> XUN（xray-proxy ProxyServer，socks 入站）
                       │
                       ▼ RealityOutbound::connect(dest)
              RealityConnector::connect(addr)
                1. start_handshake()：临时 X25519 + ECDH
                2. 构建 ClientHello（指纹模拟），AAD 用置零 session_id，
                   encrypt_session_id 回填（AES-256-GCM，
                   key=AuthKey, nonce=random[20:32]）
                3. 发送并读取服务端记录，derive_handshake_keys(tls_shared)
                4. 证书判定（verify_certificate_and_cv）→ Temporary
                5. 发送客户端 Finished
                       │
                       ▼ 服务器（xray-reality server_handshake.rs →
                         xray-proxy handle_vless_over_reality()）
              RealityServer::validate_client_hello()
                （SNI / ECDH / derive_with_salt / 解密 session_id /
                  时间戳 / short_id）
                       │
              ┌────────┴─────────┐
              ▼                  ▼
        验证通过            验证失败
   generate_server_hello    FallbackHandler
   （server_random 纯随机）    转发到 dest
              │
              ▼ Tls13ServerHandshake
   加密握手消息 + derive_application_keys
              │
              ▼
   RealityTransport<TcpStream>（记录级加解密）
              │
              ▼ accept_request()
   校验 UUID → 解析目标 → 连接目标
              │
              ▼ tokio::io::copy / relay
        双向数据转发（VLESS 响应头先行）
```

密钥派生链：`shared_secret = X25519(客户端临时密钥, 服务端公钥)` → `AuthKey = HKDF-SHA256(salt=random[:20], ikm=shared_secret, info="REALITY")` → TLS 1.3 握手/应用流量密钥（`Tls13KeySchedule` + HKDF-Expand-Label）。
