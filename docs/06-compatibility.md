# 兼容性测试方案

> 兼容性测试文档

本文档定义 XUN 与 xray-core 的兼容性测试方案：用例清单、版本化互通矩阵与各行为面的运行入口。

## 1. 测试目标

确保 XUN 实现与 xray-core 完全互操作：

| 测试场景 | 客户端 | 服务端 | 优先级 |
|----------|--------|--------|--------|
| 场景 A | XUN | xray-core | P0 |
| 场景 B | xray-core | XUN | P0 |
| 场景 C | XUN | XUN | P0 |

矩阵化视图（上游版本 × 行为面）见 §4——它回答「自哪个版本起、哪个行为面分叉」；本节保留用例 ID 清单，作为矩阵行的用例来源。

## 2. 测试环境

### 2.1 依赖版本

```yaml
xray-core: v26.11.9（pinned 互通二进制）
  来源: https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip
  sha256: b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82（linux/amd64 zip）
源码基线: v26.10.17（xray-core-src/）
XUN: 当前开发版本
操作系统: Linux/macOS/Windows
```

> pinned 二进制 URL 与 sha256 在此登记（tracked），换 pin 时同步更新。

### 2.2 上游行为差异（互通基线须知）

互通二进制 pin 为 v26.11.9；以下上游行为差异以 v26.10.17 源码参考树为对齐基线：

1. xray-core ≥ v26.10.17 的 REALITY 服务端强制要求 ClientHello 携带 `X25519MLKEM768` key share，否则按无效连接回落。rs 客户端恒提供该 share，对新旧版均兼容（`postQuantum` 配置无行为差异）。
2. 同版起 freedom 出站默认 blackhole 私网/环回目标，rs 镜像该默认行为（语义与 core 逐项对齐）：vless 等公网型入站默认黑洞私网/环回目标 30–90s 随机挂住，socks/http 等本地型入站豁免；`finalRules` 可覆盖默认。需要代理环回/内网目标的部署须显式放行（如 `{"action":"allow","ip":["127.0.0.0/8"]}`），与 xray-core 的迁移方式一致。
3. `streamSettings.security` 未知取值（含已移除的 `xtls`）在配置编译期报错，不再静默降级为明文——与上游 `ParseSecurity`（`infra/conf/transport_internet.go`）一致。另：`security: "reality"` 仅对 VLESS 入站生效，配置在 socks/http/dokodemo-door 入站上时启动期拒绝（上游会把 REALITY 参数交给对应传输实现，rs 只有 VLESS 一条 REALITY 实现；这是有意 fail-closed 的分歧）。
4. 证书链的 `nameConstraints` 只强制 `dNSName` / `iPAddress` 两类子树（含根锚自带的约束）。`critical` 约束若含 `rfc822Name` / `uniformResourceIdentifier` 等未强制形式，rs 按未处理关键扩展拒绝相关证书（比 core 更严，fail-closed）；非 critical 时 rs 只忽略这些子树，而 core 继续按 email/URI 约束校验。该差异只影响「用命名约束限制邮件/URI 身份」的链，WebPKI 中无此形态。
5. SOCKS 入站的 `settings.auth`/`settings.accounts`：core 对未知 `auth` 取值静默按 no-auth 处理、`auth: noauth` 时忽略 `accounts`（proxy/socks/protocol.go:109-112）；rs 在配置编译期拒绝这些组合（未知取值、`accounts` 缺 `auth: "password"`、`auth: "password"` 无 `accounts`），避免携带凭据的配置静默启动为无认证代理（fail-closed）。`accounts` 同时接受 core 的数组形态 `[{user, pass}]` 与 rs 对象形态 `{user: pass}`；方法协商与 RFC 1929 子协商语义与 core 一致（无可用方法回 `0xFF`，凭据错误回 `[0x01, 0xFF]`）。重复用户：core 构建账号 map 时后者静默胜出，rs 在配置编译期拒绝并报出用户名。凭据比较走常量时间（固定哑值 + `subtle`），HTTP 入站的 Basic 校验共用同一实现。
6. 真实证书路径（客户端证书校验失败）：core 在报错前会对目标站点发起一轮 HTTP/2 爬取（`spiderX`/`spiderY` 驱动，reality.go `!uConn.Verified`，v26.10.17，连接保持打开）；rs 有意跳过爬取，校验失败即断连。core 的认证失败路径会在目标站点侧留下真实请求，rs 不会——两侧因此可被观测区分。
7. TCP 套接字选项：上游 `transport/internet/system_dialer.go` 给拨号连接默认开 keepalive（Idle/Interval 各 45s），不覆盖收发缓冲。rs 出站只设 `TCP_NODELAY`、不设 TCP keepalive、不设 `SO_RCVBUF`/`SO_SNDBUF`（保留内核窗口自适应）；半开连接由应用层空闲超时回收（relay `CONN_IDLE`、mux idle monitor、xhttp 心跳）。入站 accept 侧设 `TCP_NODELAY` 与 keepalive（30s）。
8. HTTP 入站的 `settings.accounts`/`settings.users`：core 在 `HTTPServerConfig.Build` 中以非 nil 的 `accounts` 覆盖 `users`（`infra/conf/http.go`）；rs 采用同一优先级，并额外接受 rs 对象形态 `{user: pass}`（`users` 别名同样接受该形态，core 仅接受数组）。数组项缺 `user`/`pass` 与重复用户均在配置编译期拒绝，重复用户的处理同第 5 条；避免携带凭据的配置静默降级为无认证开放代理（fail-closed）。

9. XUDP 服务端注册表条目：core 无条目上限，rs 设 1,024 条上限。到顶先回收已进入 Expiring 的条目，若全部条目处于 Initializing 或 Active 则拒绝新关联并回带 error 位的 End。该差异只在同一 handler 上同时存在超过 1,024 个不同 Global ID 时可见，取舍是把注册表内存与上游 socket 压在 1 GiB 包络内。

10. Windows 监听套接字不开 `SO_REUSEADDR`：unix 上该选项让监听重绑 `TIME_WAIT` 留下的端口、而活跃监听仍拒绝绑定，Windows 上它却让第二个套接字抢占正在监听的端口并分流连接。rs 与 Go 标准库一致，Windows 监听保持默认独占语义，重复端口在启动期报错。XUDP 下行 `recv_buf` 在 Windows 收到超过缓冲的数据报时，内核以 `WSAEMSGSIZE` 报错并留下前缀，rs 将其归一回短读截断语义；非连接套接字的 `recv_buf_from` 无法取回已被消费数据报的源地址，保持该错误，由下行泵按每包失败丢弃。

11. SOCKS5 与 HTTP 代理出站只支持明文 TCP 上的 CONNECT 隧道，限单个服务器和至多一组账号，不支持 UDP、复用或到上游代理的 TLS。用户名密码认证不加密代理链路。

12. 普通 HTTP 正向代理不转发协议升级请求。HTTPS 使用 CONNECT 隧道，不接受非隧道的 `https://` 绝对 URI。客户端连接复用要求 `Proxy-Connection: keep-alive` 且响应无正文或有明确的 `Content-Length`，每次请求独立连接目标。

13. SOCKS、HTTP 和 VLESS 入站在 `listen: "::"` 时可用 `streamSettings.sockopt.v6only` 明确选择 IPv6 单栈（`true`）或 IPv4 与 IPv6 双栈（`false`）。省略该选项沿用系统默认值。指定 IPv6 地址只接受 `true`，IPv4、Unix 套接字、dokodemo-door 和出站不接受该选项。此处不支持其他 `sockopt` 字段。

14. 控制面 API 配置：XUN 使用顶层 `api.listen`（必填）与 `api.token` 直接监听本地 HTTP/1.1/gRPC 面，配置块缺省关闭；`api.listen` 是 XUN 自有语义，不是 xray-core 的 `api.tag`/`api.services` 加 dokodemo-door 路由暴露方式。上游 `api.tag`/`api.services` 不被解释（配置检查给出未实现警告，`--strict` 可将其视为失败）。XUN 额外提供受同一 Bearer 鉴权的 `GET /status` 只读状态快照与豁免鉴权的 `/readyz`。
15. 入站 `tag`：多个入站共享同一显式 tag，或存在多个空 tag 时，配置编译期拒绝并报告冲突下标；单个空 tag 合法可用，处理器注册与按 tag 索引的嗅探表不会静默覆盖。
16. VLESS 出站配置：`settings.vnext` 与 `settings.vnext[0].users` 各自仅接受恰好一项，空数组或多项在配置编译期拒绝（与上游单成员约束一致）；不提供多 vnext 或多用户负载均衡。
17. 配置编译期拒绝以下组合：同一传输上重叠的非零监听端点（含 `api.listen` 与 TCP 入站冲突）；VLESS 入站 `settings.clients` 内重复的客户端 UUID；明文 VLESS 使用 `xtls-rprx-vision`（Vision 仅允许 REALITY raw）；`minClientVer` 大于 `maxClientVer` 的反向版本范围；XHTTP 出站经 HTTP/1.1 使用 `stream-one`/`stream-up`（这两种模式要求 HTTP/2，不降级为 packet-up）。通配地址覆盖同族所有地址，显式设置 `sockopt.v6only: false` 的 `::` 还覆盖 IPv4；未设置时，跨族绑定能否共存由系统决定。

### 2.3 刻意不实现的项

（代码里看不到不存在的东西，在此登记，避免被当成遗漏重新实现）

| 项 | rs 行为 | 原因 |
|---|---|---|
| `allowInsecure` | 配置期硬错误 | 上游已把该键改为配置期硬错误；不制造"配了不安全开关但上游已拒绝"的语义分叉 |
| `pinnedPeerCertSha256` | 配置期硬错误 | 与上游现状一致 |
| 系统根证书 | 只用内置 Mozilla 根集 + 用户 `certificates`；`disableSystemRoot: true` 时只用用户锚 | 避免同机不同信任集导致不可复现 |
| P-521 / SHA-1 证书签名 | 不支持 | 证书栈覆盖范围缺口 |
| 出站 TCP keepalive / `TCP_USER_TIMEOUT` | 不设 | 改变失败收敛时延，属行为变更，需单独论证阈值与互通验收 |

### 2.4 网络拓扑

```text
┌──────────┐     ┌──────────┐     ┌──────────┐
│  Client  │────>│  Server  │────>│  Target  │
│(REALITY) │     │(REALITY) │     │ Website  │
└──────────┘     └──────────┘     └──────────┘
```

## 3. 功能测试用例

> 矩阵化视图见 §4；本节是矩阵行引用的用例 ID 清单。

### 3.1 基础握手测试

| ID | 测试项 | 预期结果 |
|----|--------|----------|
| F01 | X25519 密钥交换 | 握手成功 |
| F02 | X25519MLKEM768 密钥交换 | 握手成功 |
| F03 | 有效 ShortId | 认证通过 |
| F04 | 无效 ShortId | 回落到目标网站 |
| F05 | 时间戳超出范围 | 回落到目标网站 |
| F06 | 版本号验证 | 按配置处理（`reality_routes.rs::client_version_range_routes_outside_bounds_to_fallback`） |

### 3.2 证书验证测试

| ID | 测试项 | 预期结果 |
|----|--------|----------|
| C01 | 临时证书验证 | 连接建立 |
| C02 | 真实证书检测 | 报错断连（core 该路径伴随 Spider 爬取，rs 有意跳过，见 §2.2 第 6 条） |
| C03 | 无效证书检测 | 验证密钥不匹配时拒绝握手 |
| C04 | ML-DSA-65 签名验证 | 配置匹配的验证密钥时握手成功 |

### 3.3 回落测试

| ID | 测试项 | 预期结果 |
|----|--------|----------|
| B01 | 认证失败回落 | 转发到目标网站 |
| B02 | 回落限速 | 速率符合配置（`limitFallbackUpload`/`limitFallbackDownload`：afterBytes 后按 bytesPerSec 令牌桶节流，burstBytesPerSec 为突发容量） |
| B03 | 目标网站不可达 | 连接关闭 |

### 3.4 协议字节差分（golden 向量）

pinned xray-core v26.11.9 在明文 VLESS 链路（`security=none`）上发出的线级字节，固化为 `crates/xray-vless/tests/vectors/` 下的 hex 向量；v26.11.9 的重采结果与 v26.10.17 既有向量逐字节一致。XUN 解析器解析并断言语义字段（`crates/xray-vless/tests/golden_vectors.rs`，workspace 回归的一部分）。向量文件是常驻契约；rs 侧发射方向由黑盒 interop 覆盖，不在向量范围。

| ID | 测试项 | 向量与断言 | 预期结果 |
|----|--------|------------|----------|
| G01 | VLESS 请求头三种地址形态（IPv4/域名/IPv6） | `vless_request_tcp_*.hex` | 版本、UUID、命令、目的地址/端口逐字段还原，载荷尾部不动 |
| G02 | mux.cool 帧序列（无地址请求头 + New+DATA/End ×2 会话） | `mux_frame_sequence.hex` | 会话 ID 顺序、Target、载荷逐帧断言 |
| G03 | VLESS UDP 数据报（command=2 + 长度前缀分帧） | `vless_udp_datagrams.hex` | 逐帧还原 datagram 载荷（采集时需 `XRAY_CONE_DISABLED=true`，否则 core 改写为 666 XUDP 形态，该形态由 `xudp_interop.rs` 黑盒覆盖） |

## 4. 版本化互通矩阵（上游版本 × 行为面）

> 版本范围：矩阵针对 pinned 互通二进制 **v26.11.9**；行为条目以 v26.10.17 源码参考树为对齐基线（基线登记见 §2.1）。历史对照列（如 v25.12.8）不纳入；补列前须先解决旧版本二进制的资产负担（获取、保管、许可与校验和）。
>
> 结构化视图由 `scripts/verify.sh --matrix --json` 从本节表格与 §2.1 的 pinned 版本派生；`运行入口` 是静态覆盖入口而非运行结果，未覆盖与部分覆盖行保留 `NOT-RUN` 或 `无专用端到端运行用例` 标记。

### 4.1 协议互通

| ID | 行为面 | 用例 | 运行入口 |
|----|--------|------|----------|
| vless.reality | REALITY 握手与会话认证（双向） | F01、F03 | `xray-reality/tests/xray_rs_client_test.rs`（rs→core）；`xray-bin/tests/mux_interop.rs`、`xudp_interop.rs`（core→rs 的 REALITY 通道） |
| vless.mlkem | ML-KEM 混合密钥交换（≥v26.10.17 服务端强制 share） | F02 | `xray-reality/tests/xray_rs_client_test.rs`（v26.11.9 core 服务端强制 share） |
| vless.certificates | 临时证书与签名验证（含 ML-DSA-65） | C01、C04 | C01 `xray-reality/tests/xray_rs_client_test.rs`；C04 `reality_compat.rs::signed_certificate_completes_handshake`（XUN 本地） |
| vless.vision | Vision 流控（双向） | — | `transport_interop.rs`（TCP Vision 双向）；XUDP 的 Vision 形态见 `xudp_interop.rs` |
| vless.mux | mux.cool TCP 流复用（双向） | — | `mux_interop.rs` |
| vless.xudp | XUDP（666 独立形态 + 9527 共享隧道，双向） | — | `xudp_interop.rs` |
| vless.udp_datagram | VLESS UDP datagram（command=2 长度前缀） | G03 | `xray-bin/tests/udp_datagram.rs`（本地回环）、`udp_interop.rs`（双向互通，核对命令字） |
| vless.ws_httpupgrade | WebSocket / HTTPUpgrade（security=none 四臂） | — | `transport_interop.rs`（WebSocket / HTTPUpgrade security=none 双向四臂） |
| vless.xhttp | XHTTP（双向 + packet-up/downloadSettings 变体） | — | `xhttp_interop.rs`；`proxy_compat.rs::packet_up_rejects_stream_shapes_then_accepts_a_packet` |
| vless.tls | 标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向） | — | `xray-bin/tests/tls_interop.rs`（XHTTP 使用 stream-one，验证并发往返与连接释放） |
| vless.reality_outbound | REALITY 客户端出站（上行不等待响应头） | — | `reality_routes.rs::ordinary_reality_uplink_reaches_echo` |
| vless.fallback_relay | 回落中继字节透明（传输面） | B01 | `reality_routes.rs::fallback_matches_direct_echo_byte_for_byte` |
| vless.golden | 协议字节差分（golden 向量） | G01、G02、G03 | 断言 `xray-vless/tests/golden_vectors.rs` |
| vless.geo_assets | 真实资产对照（geo 按 kind 分层采样 rs↔core） | — | `geo_real_assets.rs` |
| vless.fingerprint_golden | 指纹金标（uTLS ClientHello 字节差分） | — | `fingerprint_golden.rs`（三预设比对） |

### 4.2 配置接受

| ID | 行为面 | 运行入口 |
|----|--------|----------|
| config.network_raw | `network: "raw"` 归一化为 `"tcp"` | `xray-bin/tests/inspection.rs::show_materializes_defaults_sources_and_redacts_secrets` |
| config.fallback_dest_alias | 回落目标 `dest`/`target` 双名接受 | `xudp_interop.rs`（使用 target）、`transport_interop.rs`（使用 dest）；`reality_compat.rs::target_and_dest_relay_identical_payloads` |
| config.reality_public_key | REALITY 客户端公钥字段优先级 | `reality_password_precedes_public_key_when_nonempty` |
| config.version_range | `minClientVer`/`maxClientVer` 配置链端到端 | `xray-reality/src/auth.rs::test_validate_version_range`；`reality_routes.rs::client_version_range_routes_outside_bounds_to_fallback` |
| config.share_pqv | VLESS 分享链接 `pqv`（REALITY `mldsa65Verify`）编解码与导入 | `generation.rs::post_quantum_share_link_round_trips_into_valid_client` |
| config.http_parity | 同一 fixtures 下 rs↔core HTTP 入站平价 | `proxy_compat.rs::http_forward_and_connect_match_core`（GET 和 CONNECT） |
| config.final_rule | freedom 私网/环回黑洞默认（对齐 core，`finalRules` 覆盖） | `xray-proxy/src/final_rule.rs`；`proxy_compat.rs::freedom_blocks_loopback_until_explicitly_allowed` |
| config.security_unknown | `security` 未知取值编译期报错（fail-closed） | `xray-bin/tests/inspection.rs::password_none_does_not_rewrite_legal_security_or_hints` |

### 4.3 错误行为

| ID | 行为面 | 用例 | 运行入口 |
|----|--------|------|----------|
| error.short_id | 无效 ShortId → 回落 | F04 | `xray-reality/src/auth.rs`；`reality_compat.rs::unknown_short_id_selects_fallback` |
| error.timestamp | 时间戳超窗 → 回落 | F05 | `xray-reality/src/auth.rs`；`reality_compat.rs::expired_client_time_selects_fallback` |
| error.auth_decrypt | 无效 auth/解密失败/密文被改 → 回落（触发面） | B01 | `xray-reality/src/auth.rs`（密文、标签和附加数据校验）；`reality_compat.rs::different_server_key_selects_fallback` |
| error.version_range | 客户端版本号区间路由 | F06 | `xray-reality/src/auth.rs::test_validate_version_range`；`reality_routes.rs::client_version_range_routes_outside_bounds_to_fallback` |
| error.real_certificate | 真实证书路径报错断连（rs 跳过 core 的 Spider 爬取） | C02 | `reality_compat.rs::ordinary_tls_certificate_closes_proxy_route` |
| error.invalid_certificate | 无效证书检测断连 | C03 | `reality_compat.rs::mismatched_certificate_verifier_rejects_handshake` |
| error.garbage_bytes | 垃圾字节注入仅关闭单连接 | — | `proxy_compat.rs::invalid_protocol_closes_only_the_affected_connection` |
| error.fallback_rate_limit | 回落限速 | B02 | `reality_compat.rs::fallback_observes_configured_upload_and_download_rates` |
| error.fallback_unreachable | 回落目标不可达 → 连接关闭 | B03 | `reality_compat.rs::unreachable_target_closes_fallback_connection` |
| error.xhttp_variant_mismatch | XHTTP 变体错配容错（fail-closed） | — | `proxy_compat.rs::packet_up_rejects_stream_shapes_then_accepts_a_packet` |

## 5. 测试入口与执行

### 5.1 功能与互通测试

功能与互通测试的清单与运行入口以本节为准。其中 rs 客户端 → xray-core 服务端方向的 P0 套件为 `crates/xray-reality/tests/xray_rs_client_test.rs`，功能回归统一用：

```bash
cargo nextest run --workspace
```

### 5.2 性能测试

吞吐/建连延迟/内存/CPU 一体基线（#[ignore]，release 构建手动运行）：

```bash
cargo test --release -p xray-bin --test perf_baseline -- --ignored --nocapture
```

## 6. 测试配置模板

> **配置字段对应关系**：REALITY 客户端优先使用非空 `password`，否则使用 `publicKey`。
> **回落目标字段别名**: 回落目标在 xray-core 历史上叫 `dest`，新版改名 `target`；XUN 两名均接受。本节 xray-core 模板用 `target`，其余文档沿用 `dest`。
> **network 取值**: xray-core 新版本使用 `"raw"`，旧版与 XUN 生成的模板为 `"tcp"`。rs 两侧拼写均接受（解析期将 `"raw"` 归一化为 `"tcp"`，genconfig 输出仍为 `"tcp"`），配置直接抄自新版 xray-core 可用。
> **flow 取值**: 客户端 `flow` 可留空或设为 `xtls-rprx-vision`；`transport_interop.rs` 覆盖 TCP Vision 双向 interop，`xudp_interop.rs` 覆盖 Vision 流控下的 XUDP 形态。

### 6.1 服务端配置 (xray-core)

```json
{
  "inbounds": [{
    "listen": "0.0.0.0",
    "port": 443,
    "protocol": "vless",
    "settings": {
      "clients": [{"id": "test-uuid", "flow": ""}],
      "decryption": "none"
    },
    "streamSettings": {
      "network": "raw",
      "security": "reality",
      "realitySettings": {
        "target": "www.microsoft.com:443",
        "serverNames": ["www.microsoft.com"],
        "privateKey": "test-private-key",
        "shortIds": ["abcd1234"]
      }
    }
  }]
}
```

### 6.2 客户端配置 (XUN)

```json
{
  "outbounds": [{
    "protocol": "vless",
    "settings": {
      "vnext": [{
        "address": "server.example.com",
        "port": 443,
        "users": [{"id": "test-uuid", "flow": ""}]
      }]
    },
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {
        "serverName": "www.microsoft.com",
        "publicKey": "test-public-key",
        "shortId": "abcd1234",
        "fingerprint": "chrome",
        "spiderX": "/"
      }
    }
  }]
}
```

## 7. 问题排查

### 7.1 常见问题

| 问题 | 可能原因 | 解决方案 |
|------|----------|----------|
| 握手失败 | AuthKey 派生错误 | 检查 HKDF 参数 |
| 认证失败 | session_id 加密错误 | 检查 AAD 参数 |
| 证书验证失败 | HMAC 计算错误 | 检查签名位置 |
| 回落异常 | 目标网站配置错误 | 检查 target 设置 |

### 7.2 调试模式

```json
{
  "realitySettings": {
    "show": true
  }
}
```

启用后会输出详细的握手信息用于调试。
