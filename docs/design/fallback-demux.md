# REALITY 回落分流（demux）设计

> 行为对齐目标：xray-core v26.10.17（源码参考树 `xray-core-src/`）
> 本文定位：回落分流表的匹配算法、xver 与限速语义基线；触发判定语义（何时走分流、何时断连）不在本文。

## 1. 背景

rs 的回落当前是单 target（`xray-reality/src/fallback.rs` `FallbackHandler`，认证失败一律转发 `realitySettings.target`），不支持按 SNI/ALPN/path 分流。共站部署（REALITY 与其他协议/Web 服务共享 443）需要 xray-core 的 `fallbacks` 匹配表语义。

## 2. xray-core 语义基线（v26.10.17）

- **配置位置**：`fallbacks` 挂在 **VLESS 入站 settings 层**（`infra/conf/vless.go` L37 `VLessInboundFallback`），不是 `realitySettings`。条目字段：`alpn?`、`path?`、`dest`、`xver?`（pb 另有 `name`/`type`，分别对应 SNI 匹配键与拨号网络类型，conf 层可省略）。
- **匹配表**：`map[Name(SNI)][ALPN][Path] → Fallback`（`inbound.go` L122-125）。构建时空键条目向具体条目通配继承（三段填充循环）：`""` name 条目充当所有 name 的 alpn/path 兜底，`""` alpn、`""` path 同理。
- **匹配算法**（auth 失败后，`inbound.go` L319-410）：
  1. `name` 为 ClientHello SNI（小写）。先精确命中；未命中则最长子串回退，在所有非空 name 键中取 `name.contains(key)` 的最长者；仍无则回落到 `""`；`""` 也不存在则告警并断连（`failed to find the default "name" config`）。
  2. `alpn` 为协商 ALPN（小写）。精确命中否则回落到 `""`；`""` 不存在则断连。
  3. `path`：仅当该 alpn 桶需要 path 区分（`len(pfb) > 1 || pfb[""] == nil`）时提取。算法：跳过 h2c（缓冲第 4 字节为 `*`）；在字节 5..9 找前面是空格的 `/`（即请求行 path 起点）；从那里向后最多扫到第 64 字节，遇 `\r`/`\n` 停止（无 path）、遇 `?` 或空格结束；按精确匹配提取串（含前导 `/`，不含 query）；未命中回落到 `""`；`""` 不存在则断连。
  4. 拨号 `dest`（xray-core 重试 ×5、指数退避 100ms 起；rs 单次拨号，不重试）。
- **xver**：写往 dest 的首批字节前置 PROXY 协议头。`xver=1`：v1 文本（`PROXY TCP4 <remote> <local> <rport> <lport>\r\n`；地址非 IP 时 `PROXY UNKNOWN\r\n`）；`xver=2`：v2 二进制（签名 `\r\n\r\n\0\r\nQUIT\n` + v2 PROXY 头，AF_INET/AF_INET6 STREAM）。IP 类型判定：remote 地址含 `:` 即 v6。
- **无 fallbacks 配置**：xray-core 认证失败直接断连；rs 回落到 `target`（兼容扩展，见 §3 决策）。

## 3. rs 设计与决策

- **触发点（含编码层 isfb 门控）**：认证失败在 REALITY 层就是 client↔target 透明管道（`xtls/reality` tls.go：失败时 `io.Copy` 双向直通），不走分流表。分流表作用于认证成功后的解密明文流；触发判定：首块过短直分流、版本字节非 0 或坏 UUID 经 `DecodeRequestHeader` 返回 `isfb` 走分流、解码阶段读错误含超时直接断连不走分流（rs 由 `classify_first_block` 镜像 vendored `encoding.go` 的 isfb 穿透语义，并有字节级对照钉子）。rs 对应接缝：`handle_vless_over_reality` 在解码前单次 read 预读首块（≤4 KiB，10s 超时，超时按空 first 继续），命中门控即交 `FallbackRouter::relay`；未配 `fallbacks` 时不预读，报错断连。
- **配置面**（对齐 xray-core）：VLESS 入站 settings 新增 `fallbacks: [{name?, alpn?, path?, dest, xver?}]`；`name` 为 SNI 匹配键，`xver ∈ {0,1,2}`。`realitySettings.target` 语义不变：认证失败直通目的地。
- **匹配实现**：`xray-reality/src/fallback.rs` 新增 `FallbackRouter`（条目表 + 逐级匹配），语义逐条对照 §2；无默认条目可落时按 xray-core 断连。
- **SNI/ALPN 来源**：SNI 取自 ClientHello（握手结果透传）；**ALPN 恒为空**（Go TLS 仅在服务端配置了 NextProtos 时才协商，而 REALITY 服务端配置 `NextProtos: nil`（`transport/internet/reality/config.go:31`，上游注释明示 should be nil），协商结果恒为 `""`，故 REALITY 入站的 ALPN 匹配永远落 `""` 默认桶；带具体 ALPN 键的表项对 REALITY 入站永远选不中）。匹配前统一小写。
- **path 提取**：在 VLESS 解码前预读首个解密应用数据块（单次 read，≤4 KiB），经 Prefix 适配层供解码器消费；解码成功时适配器未消费的尾部字节按流序并回 `initial_payload`，解码失败时按触发判定分流或断连（语义见触发点）。
- **xver**：v1 + v2 都做（对齐 pb 语义）；任一端地址不可用或双端地址族不一致（xray-core 在该情形会发出畸形头）时发标准 `PROXY UNKNOWN` 形式。
- **范围裁剪**（不支持，配置期遇到即报错）：`from`（端口段，透明代理场景）、unix socket `dest`、`type` 非 tcp。
- **验收**：单测覆盖匹配表继承 / 最长子串 / path 算法 / h2c 守卫 / xver 字节；xray-core 对照 e2e：同一 fixture 配置分别打 rs 与 xray-core 服务端，断言两个 dest 收到的字节流一致。

## 4. 边界

- 认证失败路径维持直通 target 行为（与 xray-core 字节流等价），不走分流表。
- 回落限速按 xray-core `limitFallbackUpload`/`limitFallbackDownload` 的语义（afterBytes 豁免 + 令牌桶）；不随分流表按条目配置，保持 REALITY 全局语义。
