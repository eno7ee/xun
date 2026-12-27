# REALITY 认证前回落:坏 UUID 走 fallbacks 表

> 行为对齐目标:xray-core(vendored 源 `xray-core-src/`,权威语义以其为准)

## 1. xray-core 语义

### 1.1 两层回落

core 的 REALITY 入站有两层相互独立的回落:

- **REALITY 层**:REALITY 握手认证失败,裸流镜像到伪装目标 `dest`(rs 对应路径:`crates/xray-reality/src/server_handshake.rs:99/:119` 的 relay_via_fallback);
- **VLESS 层**:握手成功后,`Process`(`xray-core-src/proxy/vless/inbound/inbound.go:271-`)对解密后首块做 VLESS 请求判定,失败且 `isfb` 为真时按 fallbacks 表(name/alpn/path 三级)回落。

VLESS 层的精确语义(inbound.go:304-311 + encoding.go:64-132):

```text
napfb = fallbacks 表;isfb = (napfb != nil)
if isfb && firstLen < 18:  err = "fallback directly"        # isfb 保持 true
else: 解码请求头 DecodeRequestHeader(isfb, first, ...)

DecodeRequestHeader:
  version = first[0]                     # isfb 时直接从首块取
  version != 0          → return isfb   # 透传:配置了表即回落(encoding.go:130)
  version == 0:
    id = first[1..17]                    # isfb 时 UUID 只从首块取(:85)
    validator.Get(id) == nil
                          → return isfb  # 坏 UUID 透传:配置了表即回落(:94-97)
    addons/command/address 解析失败
                          → return false # 显式断连,即使配置了表(:105/:110/:126)
    成功                  → return false

if err != nil && isfb: 清除读死线,提取 SNI/ALPN,按表回落(inbound.go:313-356)
```

要点:**版本 0 + 坏 UUID 在配置了 fallbacks 时走回落**——`DecodeRequestHeader` 把入参 `isfb` 原样透传(encoding.go:96),而 `isfb` 在有表时恒为 true(inbound.go:305)。UUID 判定发生在首块定长前缀上(`first[1..17]`,encoding.go:85),先于 addons/command/address 的任何进一步读取。超时路径同样断连:core 的所有超时路径要么在首块读取处直接 `return errR`(inbound.go:288-290),要么在解码中途显式返回 `false`(encoding.go:74/89/105/110)——**core 的超时从不回落**。另核对(边界):core `Buffer.ReadFrom` 是单次 `reader.Read`,上限 `buf.Size = 8192`;rs 一次 read ≤ 4096——只影响首块切分位置,不影响分类与回放字节序。

### 1.2 ALPN 路由键:core 恒空

inbound.go:358 的 ALPN 匹配读自 REALITY 连接态的 `cs.NegotiatedProtocol`,而 REALITY 服务端 TLS 配置**不提供任何 ALPN 偏好**:`xray-core-src/transport/internet/reality/config.go:31` `NextProtos: nil, // should be nil`。按标准 Go TLS 语义(服务端 NextProtos 为空 → 不协商应用层协议),core 的 REALITY 连接 `NegotiatedProtocol` 恒为 `""`,即 **core 对 REALITY 入站的 ALPN 匹配永远落默认桶,带 ALPN 键的 fallbacks 表项永远选不中**。(注:vendored 树不含 Go 标准库补丁,`xtls/go` 内部处理细节无法仓内核实;但 `NextProtos: nil` + 标准 TLS 语义足以定论,且上游注释明示"should be nil"是有意为之。)

rs 按同一语义:REALITY 入站的 VLESS 层回落路由键恒空,SNI 键照常生效(core 以 `c.serverName` 取 ClientHello SNI,与 rs 等价);`HandshakeMeta` 只携带 SNI,不携带 ALPN(`crates/xray-reality/src/server_handshake.rs`)。连带影响:表带 ALPN 键的配置在 REALITY 入站永不选中、落默认桶;纯 demux 层(`FallbackRouter::route` 直测)的 ALPN 匹配逻辑保留,只是 REALITY 路径的入参恒空——plain VLESS 若未来接入回落表,再按其连接态语义另定。

## 2. 目标与非目标

**目标**:

1. 配置 fallbacks 时,版本 0 + 坏 UUID 的连接按表回落,目标收到的首块字节与 core 部署逐字节一致;
2. 无 fallbacks 配置时行为零变化;
3. ALPN 路由键对齐 core 恒空语义(§1.2)。

**非目标**:REALITY 层回落(与 core 对齐,见 `server_handshake.rs` 的 relay_via_fallback);plain VLESS 入站的 fallbacks(rs 的回落表仅 REALITY 路径编译,`compile.rs` 的 `parse_fallback_router`,扩展到 plain 路径属新范围);addons/command/address 解析失败的回落化(core 显式断连,rs 同为断连,两侧一致);超时行为(core 超时从不回落,§1.1,rs 一致,不动);回落目标拨号重试策略(core 对 dial 失败指数退避重试 5 次,inbound.go:420-427;rs 单次带超时拨号——分歧不修,目标可达性由上层重试兜底)。

### 2.1 已知边界(不修)

- **空首块预算差**:core 空首块 = EOF,单一握手死线内断连;rs 空首块含 prefetch 10 s 超时成因,其后另有 `handshake_timeout` 一段(两段计时)。**断连结果与 core 一致,预算不一致**;本文对空首块的主张仅限结果一致。
- **预读窗口后到达的回落流量**:首块在 prefetch 10 s 窗口之后才到的非 VLESS 流量(如慢启动 HTTP),rs 返空块走 `accept_request` → `InvalidVersion` 断连;core 首读即得、走回落。抗探测文档语义下的已知盲区,未来候补项。

## 3. 方案

### 3.1 认证前移:首块早判,前缀免于消费

"失败携带前缀"的诉求(回放已被解析消费的字节)通过**把 UUID 判定前移到任何消费发生之前**消解:首块 `first` 尚未被 `accept_request` 触碰,天然就是完整回放前缀,无需记录包装器、无需改 `accept_request` 的错误形态。

判定逻辑归属协议 crate(ingress.rs 模块文档的既有分工:协议知识在 xray-vless,入站层只做处置),`ClientTable::classify_first_block`(`crates/xray-vless/src/ingress.rs:135`):

```text
enum FirstBlockVerdict { Fallback, Admit }

ClientTable::classify_first_block(first: &[u8]) -> FirstBlockVerdict:
  first.is_empty()           → Admit          # core: 空首块在首块读取处 errR 断连
                                                # (inbound.go:288-290),到不了回落判定;
                                                # 归入解码路径 → EOF/超时断连,与 core 一致
  first.len() < 18           → Fallback       # core: "fallback directly"
  first[0] != 0              → Fallback       # core: version 透传
  first[0] == 0:
    clients.get(first[1..17]) 存在 → Admit
    否则                       → Fallback     # core: 坏 UUID 透传
```

单元测试覆盖边界(17/18 字节、版本字节、UUID 命中/未命中、空首块):`ingress.rs` 的 `classify_first_block_mirrors_core`。

### 3.2 调用点

REALITY 入站的门控调用分类器(`crates/xray-proxy/src/handler/reality/vless.rs`):

```text
if let Some(router) = fallbacks {
    if clients.classify_first_block(&first) == Fallback {
        router.relay(transport, …, first)     # 前缀 = 完整 first,签名不变
    }
}
```

`FallbackRouter::relay`(`fallback_demux.rs:201-245`)满足全部要求:泛型流、按 `first` 路由(坏 UUID 的首块不是 HTTP 请求行,`extract_request_path` 返回 None,落到桶默认——与 core 对 VLESS 字节做路径提取的行为一致)、先回放 `first` 再双向 relay、空闲 timer 覆盖回落 relay。无表路由(`Ok(None)`)→ 静默关闭,与 core 的 `failed to find the default "name"/"alpn"/"path" config` 断连一致(vless.rs:87-93)。

无 fallbacks 配置时整个分支不存在,`first` 为空块直接进 `accept_request`——零变化。

## 4. 测试与验收判据

回落目标测试基建:handler 级 `fallback_demux.rs:543-602`(真实 loopback TCP 目标 + duplex 客户端 + `FallbackRouter` fixture);加密回放用例需**对偶 keys 的 `RealityTransport`**(write/read keys 互换的测试构造)作对端写入加密记录。e2e 级回落对照当前 NOT-RUN（当前树无对应入口）。

行为判据:

1. **坏 UUID 回落**:fallbacks 表(含默认项)+ 首块 = 版本 0 + 未注册 UUID + 任意尾部 → 回落目标收到的字节与首块逐字节一致;连接后续双向可用;**未写入任何 VLESS 响应头**;
2. **好 UUID 不误伤**:同配置 + 已注册 UUID → 正常 VLESS 服务路径(早判不得误路由);
3. **无表断连**:不配 fallbacks + 坏 UUID → 断连;
4. **边界**:17 字节首块 → 回落(即使 UUID 有效——core 的 firstLen<18 无条件回落,语义照抄);版本非 0 → 回落;空首块 → 进解码路径(EOF/超时断连,不回落);
5. **无路由**:配置的表匹配失败(SNI 落空)→ 静默关闭(`Ok(None)`);
6. **ALPN 恒空**:带 ALPN 键的表 + 客户端 offer 该 ALPN → 连接落**默认桶**(对齐 core),SNI 键照常生效(vless.rs 的 `alpn_keyed_fallback_entry_never_captures_reality_traffic`)。

## 5. 行为对照

| 场景(均配置 fallbacks) | rs | xray-core |
| --- | --- | --- |
| 版本 0 + 坏 UUID | 按表回落,回放首块 | 回落(encoding.go:96) |
| 版本 0 + 好 UUID + 头部中途停滞 | 超时断连 | 断连(显式 false) |
| 版本 0 + 好 UUID + addons/地址畸形 | 断连 | 断连(显式 false) |
| 首块 < 18 字节 | 回落 | 回落(inbound.go:307) |
| 版本非 0 | 回落 | 回落(encoding.go:130) |
| 首块读取超时/EOF(空首块) | 断连 | 断连(errR);结果一致,预算见 §2.1 |
| ALPN 路由键 | 恒空,永落默认桶 | 恒空(§1.2) |
| 回落目标 dial 失败 | 单次超时 | 退避重试 5 次(不修,§2) |
| 首块在预读窗口后到达的非 VLESS 流量 | 断连 | 回落(已知边界,§2.1) |
