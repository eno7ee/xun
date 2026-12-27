# 系统架构设计

> 架构设计文档

本文描述系统架构与分层；各 crate 的模块与类型清单由模块级文档与 rustdoc（`cargo doc --open`）承载。

## 1. 架构概览

### 1.1 设计原则

- **模块化**: 各 crate 职责单一，松耦合，通过 workspace 组织
- **异步优先**: 全面采用 async/await（Tokio），每个入站连接在独立任务中处理（见 §6）
- **零拷贝倾向**: 协议编解码使用 `bytes` crate（Bytes/BytesMut），减少不必要的内存拷贝
- **类型安全**: 利用 Rust 类型系统与 `thiserror` 在编译期约束错误处理
- **如实分层**: 传输层以具体类型组合（未抽象统一 trait），见 §4.2

### 1.2 分层架构

```text
┌─────────────────────────────────────────────────────────┐
│                    Application Layer                     │
│              (xray-bin: CLI、配置加载、服务器编排)          │
├─────────────────────────────────────────────────────────┤
│                      Proxy Layer                         │
│      (xray-proxy: 入站/出站管理、路由决策、handler)        │
├─────────────────────────────────────────────────────────┤
│                    Protocol Layer                        │
│        (xray-vless: VLESS 编解码；xray-reality:          │
│         REALITY 握手、认证、加密传输、回落)                │
├─────────────────────────────────────────────────────────┤
│                      TLS Layer                           │
│  (xray-tls: TLS 1.3 密钥调度、加密记录层、ClientHello       │
│   构建/解析、浏览器指纹模拟)                               │
├─────────────────────────────────────────────────────────┤
│                     Crypto Layer                         │
│    (xray-crypto: X25519、Ed25519、AEAD、HKDF、HMAC)      │
├─────────────────────────────────────────────────────────┤
│                     Runtime Layer                        │
│                (Tokio 异步运行时)                         │
└─────────────────────────────────────────────────────────┘
```

数据面领域类型随其 wire 格式留在定义它的 crate（`Address` 与 `Destination` 在 xray-vless、`SessionId` 在 xray-tls）；跨层错误聚合内联在 xray-proxy 的 `LayerError`（见 §7.1）。

## 2. 核心组件

### 2.1 组件关系图

```text
┌──────────────┐
│ Config (bin) │
└──────┬───────┘
       │ Config::compile()（run 与 validate 共用同一路径）
       ▼
┌───────────────┐
│CompiledConfig │
└──────┬────────┘
       ├────────────────────────┐
       ▼                        ▼
┌──────────────┐        ┌─────────────────────┐
│   Inbound    │        │      Dispatcher     │
│   Manager    │        │  Router + 出站表     │
│ (按 tag 注册) │        │ freedom/reality/    │
└──────┬───────┘        │ blackhole + balancer│
       │                └──────────┬──────────┘
       ▼                           │
┌──────────────┐                   ▼
│   Inbound    │        ┌──────────────────────┐
│   Handler    │        │ 出站连接建立           │
│ (trait 对象)  │        │ (connect_tcp/open_udp)│
└──────┬───────┘        └──────────┬───────────┘
       │                           │
       └────────────┬──────────────┘
                    ▼
       ┌────────────────────────────┐
       │ xray-vless / xray-reality /│
       │ xray-transport             │
       └────────────────────────────┘
```

### 2.2 数据流

```text
Client Request
      ▼
┌─────────────┐
│   Inbound   │──── 接受连接，协议解析（VLESS 等）
└──────┬──────┘
       ▼
┌─────────────┐
│   Router    │──── Router::route(&RoutingContext) 选择出站 tag
└──────┬──────┘
       ▼
┌─────────────┐
│  Outbound   │──── 建立出站连接（direct / reality / blackhole）
└──────┬──────┘
       ▼
┌─────────────┐
│   relay     │──── 双向数据转发（xray-transport::relay）
└─────────────┘
```

## 3. Crate 结构

### 3.1 Crate 一览

Workspace 共 7 个 crate（以根 Cargo.toml 的 `members` 为准）：

| Crate | 职责 |
|-------|------|
| xray-crypto | 密码学原语：X25519 ECDH、Ed25519 签名、AEAD、HKDF-SHA256、HMAC、ML-KEM-768、ML-DSA-65 |
| xray-tls | TLS 消息解析/构建、TLS 1.3 密钥调度与加密记录层、浏览器指纹 |
| xray-reality | REALITY 协议：认证（AuthKey/SessionId）、握手编排、加密传输、回落 |
| xray-transport | TCP/UDP/WebSocket/HTTPUpgrade 具体实现、双向 relay（统计/超时；回落限速在 xray-reality） |
| xray-vless | VLESS 协议编解码、服务端请求入口（读流/分帧/认证）与账号/目标模型 |
| xray-proxy | 代理框架：InboundHandler trait、Router + Dispatcher（路由与出站选路）、handler 集合、ProxyServer |
| xray-bin | 可执行入口：CLI、JSON 配置、服务器编排、outbound、配置生成 |

> 注：workspace 中不存在独立的 `xray-config`、`xray-protocol` crate：配置解析分别位于 `xray-proxy/src/config/`（框架层，按概念分为 inbound/outbound/stream/dns/routing 子模块）与 `xray-bin/src/config.rs`（应用层），协议实现即 xray-vless / xray-reality / xray-tls。

### 3.2 Crate 依赖关系

以各 crate `Cargo.toml` 的 `[dependencies]` 中的内部依赖为准：

```text
xray-bin ──────> xray-crypto, xray-reality,
                  xray-proxy, xray-vless
                  （xray-tls 仅 dev-dependencies：集成测试直连 TLS 线）
xray-proxy ────> xray-crypto, xray-reality, xray-tls,
                  xray-transport, xray-vless
xray-reality ──> xray-crypto, xray-tls, xray-transport
xray-tls ──────> xray-crypto
xray-crypto ───> （无内部依赖）
xray-transport -> （无内部依赖）
xray-vless ────> （无内部依赖）
```

依赖无环。跨层错误聚合没有独立 crate：五个 layer crate 各自定义错误类型，`xray-proxy` 在 `error.rs` 内以 `LayerError`（`#[from]` 汇入）聚合，`ProxyError::Layer` 单变体携带。

`xray-reality → xray-transport` 供回落转发复用传输层的双向 relay 与共享空闲计时器（`xray-reality/src/fallback.rs`），限速策略本身仍在 `xray-reality`。

`xray-proxy` 直接依赖 xray-crypto 与 xray-tls 的实际消费面是：xray-crypto 用于 QUIC 嗅探器的头部保护掩码与 HKDF（`sniff/quic.rs`）；xray-tls 用于标准 TLS 终结与客户端（`handler/tls.rs`、`handler/direct.rs`、`dns.rs` 的 DoH 上游）、Vision 的内层 TLS 检测（`handler/vision/filter.rs`）与错误聚合。REALITY 握手原语本身不越层消费——握手由 `xray-reality` 封装，proxy 只调用 `xray-reality::server_handshake::establish_reality_session`。

## 4. 关键抽象

### 4.1 入站 Handler 与出站选路（xray-proxy）

入站处理器是代码中实际存在的 trait（`crates/xray-proxy/src/inbound.rs`，经 `async-trait` 标注）：

```rust
/// Inbound handler trait.
#[async_trait]
pub trait InboundHandler: Send + Sync {
    /// Handle an incoming connection.
    async fn handle(&self, conn: InboundConnection) -> ProxyResult<()>;

    /// Get the handler tag.
    fn tag(&self) -> &str;
}
```

相关类型：

- `InboundConnection { source: SocketAddr, tag: String }`
- `Destination { address: Address, port: u16 }`，构造：`Destination::new(address, port)`、`Destination::domain(host, port)`、`Destination::from_host(host, port)`（SOCKS/HTTP/CLI 文本边界：IP 字面量→IP，其余→Domain）、`Destination::from_socket_addr(addr)`。类型定义在 xray-vless（与 `Address` 同处），xray-proxy 的 `outbound.rs` 仅 re-export

`InboundManager` 以 `Arc<RwLock<HashMap<String, Arc<dyn InboundHandler>>>>` 管理 trait 对象，支持按 tag 增删查，现有实现为 VLESS（plain 与 REALITY）、SOCKS5、HTTP 和 dokodemo-door 入站。入站初始化接收 `Config::compile()` 产出的 `CompiledConfig`：启动（`run`）与 CLI `validate` 共用同一条编译路径——校验配置、编译每个入站的账号表与 settings 派生件（HTTP 认证、SOCKS 认证与 UDP 开关、dokodemo 设置、VLESS xhttp server 配置）、构建 REALITY server 与回落表、建立 `Dispatcher`（`compile.rs`）；入站 handler 构造期不再读取 `settings` JSON，也不再依赖“上游已校验”的 panic。出站侧不存在 handler trait（无 `OutboundHandler`/`OutboundConnection`/`OutboundManager` 类型），出站选路与连接统一由 `dispatcher.rs` 的 `Dispatcher` 承担——`build(routing, outbounds)` 编译 Router 与出站表（`OutboundRef::Freedom`/`Reality`/`Vless`/`Dns`/`Blackhole`），`route` 判定 tag，`connect_tcp`/`open_udp` 完成连接；黑洞出站即 `OutboundRef::Blackhole`（TCP 立即 EOF、UDP 上行吞包）。直连出站为具体类型 `DirectOutbound`（`handler/direct.rs`）。

### 4.2 传输层设计（xray-transport / xray-reality）

代码中**不存在** `Transport` / `SecureTransport` trait。传输层以具体类型组合，未抽象统一 trait：

- `xray-transport` 提供具体类型：`TcpStream`（实现 `AsyncRead`/`AsyncWrite`，可 `split()` 为 `TcpReadHalf`/`TcpWriteHalf`）、`TcpServer`、`UdpSocket`、`UdpSession`，以及配置类型 `TcpConfig`/`UdpConfig`/`ListenerConfig`；
- 加密传输由 `xray-reality::transport::RealityTransport<S>` 提供：一个包裹底层流 `S` 的泛型类型，实现 `AsyncRead`/`AsyncWrite`，对内透明完成 TLS 1.3 记录加解密；
- 双向转发由 `xray-transport::relay` 系列函数承担。

传输层不抽象统一 trait，新增传输即新增具体类型：WebSocket 与 HTTPUpgrade 即 `xray-transport` 中的具体类型；gRPC 控制面（`h2`）在 xray-proxy 内自成一平面，都不引入传输 trait。

### 4.3 路由（xray-proxy）

`Router` 是**结构体而非 trait**（`crates/xray-proxy/src/router/mod.rs`）：

```rust
pub struct Router {
    rules: Vec<CompiledRule>,          // 私有，编译后的规则
    default_outbound: Option<String>,
}

impl Router {
    pub fn new() -> Self;
    pub fn from_config(config: &RoutingConfig) -> ProxyResult<Self>;
    pub fn add_rule(&mut self, rule: &RoutingRule) -> ProxyResult<()>;
    pub fn set_default_outbound(&mut self, tag: impl Into<String>);

    /// 按序匹配规则，命中返回 outbound tag，否则返回默认出站
    pub fn route(&self, ctx: &RoutingContext) -> Option<&str>;
}
```

匹配输入为 `RoutingContext { inbound_tag, destination, source, network }`。规则匹配支持 inboundTag、域名模式（`full:`/`domain:`/`keyword:`/`regexp:`，`regexp:` 经 regex crate 真实匹配，非法表达式在配置期报错）、IP 模式（CIDR 前缀匹配与内置 `geoip:private` 私网段；`geoip:<国家>`/`geosite:<tag>` 自 v2ray `.dat` 资产加载（资产目录 依次取 `routing.geoAssetDir`、`XUN_LOCATION_ASSET`、`XRAY_LOCATION_ASSET`，首次引用解码并缓存；`@attr`/`geoip:!`/`reverse_match` 配置期显式报错））、端口与 network 维度。代码中不存在独立的 `Rule` trait。

## 5. REALITY 握手流程与状态机

### 5.1 服务端状态机

对应 `server_handshake.rs` 的 `establish_reality_session` 编排（接收 ClientHello → 验证 → 生成 ServerHello/加密握手 → 派生应用密钥 → 进入 `RealityTransport` + VLESS；认证前任何失败镜像到回落目标）：

```text
                    ┌─────────────┐
                    │    Idle     │
                    └──────┬──────┘
                           │ 读取 ClientHello
                           ▼
                    ┌─────────────┐
                    │  Receiving  │
                    │ ClientHello │
                    └──────┬──────┘
                           │
              ┌────────────┴────────────┐
              │ validate_client_hello() │
              ▼                         ▼
       ┌─────────────┐          ┌─────────────┐
       │  Verified   │          │  Fallback   │
       └──────┬──────┘          └──────┬──────┘
              │                        │
              ▼                        ▼
       ┌─────────────┐          ┌─────────────┐
       │  Sending    │          │  Proxying   │
       │ ServerHello │          │  to dest    │
       │ (signed)    │          │ (fallback)  │
       └──────┬──────┘          └─────────────┘
              │
              ▼
       ┌─────────────┐
       │ Encrypted   │
       │ Handshake + │
       │ App Keys    │
       └──────┬──────┘
              ▼
       ┌─────────────┐
       │ Established │
       │(RealityTrans│
       │ port+VLESS) │
       └─────────────┘
```

服务端验证链（`validate_client_hello`）依次为：

1. 校验 SNI 属于 `server_names`；
2. 从 key_share 扩展提取 X25519 客户端公钥；
3. ECDH 得共享密钥；
4. `AuthKey::derive_with_salt(shared, random[:20])`；
5. 以 ClientHello（session_id 字段置零）为 AAD 解密 session_id；
6. 校验时间戳（`max_time_diff`，默认值 0 表示禁用校验，与 xray-core 一致；配置项单位为毫秒）与 short_id 属于 `short_ids`。

### 5.2 客户端状态机

对应 `RealityConnector::connect` / `handshake`（`handshake.rs`）：

```text
                    ┌─────────────┐
                    │    Idle     │
                    └──────┬──────┘
                           │ connect(addr)
                           ▼
                    ┌─────────────┐
                    │  Building   │
                    │ ClientHello │
                    └──────┬──────┘
                           │ 发送 ClientHello
                           ▼
                    ┌─────────────┐
                    │   Waiting   │
                    │  ServerResp │
                    └──────┬──────┘
                           │
              ┌────────────┴────────────┐
              │ verify_server_response() │
              ▼            ▼            ▼
       ┌───────────┐ ┌───────────┐ ┌───────────┐
       │ Temporary │ │    Real   │ │  Invalid  │
       │(证书验证通过)│ │ (报错断连)│ │ (断开)    │
       └─────┬─────┘ └─────┬─────┘ └───────────┘
             │             │
             ▼             ▼
       ┌───────────┐ ┌───────────┐
       │ Send      │ │ 报错      │
       │ Finished  │ │ 断连      │
       └─────┬─────┘ └───────────┘
             ▼
       ┌───────────┐
       │ Success   │
       │{stream,   │
       │ auth_key} │
       └───────────┘
```

客户端要点：按 `fingerprint` 预设（chrome/firefox/safari，见 `xray-tls/src/fingerprint/`）构建 ClientHello；AAD 使用 session_id 字段为全零的 ClientHello 握手部分；加密后的 session_id（32 字节）原位回填；服务端鉴别依赖证书验证：解析服务端飞行后由 `verify_certificate_and_cv` 校验临时证书的 HMAC-SHA512 尾部与 CertificateVerify（配置 `mldsa65Verify` 时还要求 ML-DSA-65 签名扩展），从而区分临时证书（继续握手）与真实证书（报错断连）。真实证书路径上，xray-core 同样报错断连，但报错前伴随一轮对目标站点的 Spider 爬取，rs 有意跳过；该差异已登记为行为差异。server_random 为纯随机数，不携带任何签名。

## 6. 并发模型

基于 Tokio 多线程运行时。每个入站连接在独立 `tokio::spawn` 任务中处理：协议解析 → 路由 → 建连 → 双向 relay。relay 内部再拆分为两个方向的拷贝任务（`tokio::io::split`），任一方向 EOF 后按配置处理半关闭。relay 的实现（`xray-transport::relay` 系列函数、统计/超时）在 xray-transport；回落路径的 `limitFallbackUpload` / `limitFallbackDownload` 限速由 xray-reality 的 fallback 模块实现，本文不重复。

共享状态（handler 注册表、活动连接计数、relay 统计）通过 `Arc<RwLock<...>>` 或原子量跨任务共享，与 `Send + Sync` 的 handler trait 对象约束配合。

## 7. 错误处理

### 7.1 全局错误层次（xray-proxy）

各 layer crate 自定义错误类型；跨层聚合内联在 `crates/xray-proxy/src/error.rs`：

```rust
enum LayerError {                                  // xray-proxy 私有聚合
    Crypto(#[from] xray_crypto::CryptoError),      // 密码学错误
    Tls(#[from] xray_tls::TlsError),               // TLS 协议错误
    Reality(#[from] xray_reality::RealityError),   // REALITY 协议错误
    Transport(#[from] xray_transport::TransportError), // 传输层错误
    Vless(#[from] xray_vless::VlessError),         // VLESS 协议错误
}
```

子错误枚举要点（定义在各 layer crate，聚合处不重复定义）：

- `CryptoError`（xray-crypto）：密钥/ nonce 长度非法、公钥非法、密钥派生失败、加解密失败、签名验证失败等；
- `TlsError`（xray-tls）：记录/握手消息非法、缓冲过短、内容/握手类型非法、序列号耗尽等；
- `RealityError`（xray-reality）：认证失败、SessionId/ShortId 非法、会话过期、SNI 不匹配、证书验证失败、回落（含 `NoFallbackRoute`）、握手失败等（内含 `Crypto`/`Tls`/`Io` 自动转换）；
- `TransportError`（xray-transport）：连接失败/超时、绑定/监听失败、非法输入等；
- `VlessError`（xray-vless）：缓冲过短、版本非法、编解码错误等。

各 crate 另有自己的错误类型：上述五个 layer crate 错误经 `#[from]` 汇入 `xray-proxy` 的 `LayerError`；`xray-proxy::ProxyError`（`Config`/`Outbound`/`Protocol`/`Connection`/`Timeout`/`Layer`/`Io`）自成体系，经 `Layer(#[from] LayerError)` 单变体携带全部层错误（各臂 Display 文案带层前缀：crypto error / TLS error / REALITY error / transport error / VLESS error）；配置解析错误散在 `xray-proxy`/`xray-bin` 各自的错误/校验路径，不存在独立的 `ConfigError` 类型。

> 注：代码中不存在独立的 `ProtocolError` 类型。

### 7.2 错误传播策略

```text
底层错误(std::io / aes-gcm / hkdf ...)
    ──> #[from] 汇入 crate 级错误(CryptoError / TlsError / RealityError ...)
        ──> #[from] 汇入 xray-proxy 的 LayerError（需要跨 crate 边界时）
            ──> tracing 日志记录 + 关闭当前连接（不 panic、不波及其他连接任务）
```

## 8. 未来方向

以下能力不在代码中，亦无对应依赖（如无 `notify`、无 `metrics` crate），列为规划方向：

- **文件监听与端点变更**：基于文件监听（如 `notify`）的配置重载与 inbound/outbound 动态增删。
- **可观测性指标**：连接数/流量/握手时延等指标采集与导出（如 `metrics`/`prometheus`）；现有输出为 `tracing` 结构化日志与 relay/handler 内部的计数统计。
- **传输层 trait 抽象**：TCP/UDP/WebSocket/HTTPUpgrade 以具体类型组合，未抽象为统一 trait（见 §4.2）。

以下能力在代码中，各有独立设计文档（索引见文档索引一节）：XTLS Vision、预设指纹模拟（随机化指纹未实现）、`regexp:`/`geoip:`/`geosite:` 路由。
