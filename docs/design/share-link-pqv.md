# VLESS 分享链接与后量子验证密钥（`pqv`）

> 规范依据：XTLS/Xray-core discussion #716「VMessAEAD / VLESS 分享链接标准提案」，`pqv` 见其 §4.4.7。

## 1. 背景

REALITY 启用 ML-DSA-65 后，客户端配置需要 `mldsa65Verify`（1952 字节公钥，base64url 无填充后约 2603 字符）。分享链接是部署者把服务端参数交付给客户端的常用通道；若链接只携带 `pbk`/`sid`/`sni`，客户端要么连不上，要么被对端拒绝，且失败信息不会指向「链接少了一个参数」。因此链接必须能无损携带 `pqv`，并能被反向解析成可运行配置。

## 2. 目标

- `genconfig` 生成的 VLESS 分享链接携带 `pqv`，其值等于服务端 `mldsa65Seed` 派生的 `mldsa65Verify`。
- `genconfig --share-only` 输出恰好一行、无装饰、无硬折行的链接，可直接进入管道（客户端导出、二维码工具）。
- `import` 子命令把 `vless://` 链接还原成 XUN 客户端配置，并以 `Config::compile()` 为唯一校验权威，使「导入成功但启动失败」不可达。
- 已部署服务端可复用既有 `mldsa65Seed` 生成链接，避免重新生成 seed 导致客户端公钥与服务端私钥不匹配。

## 3. 非目标

- 不实现订阅格式（链接列表的 base64 封装、远程订阅拉取与更新）。
- 不生成二维码，仅在链接超出二维码容量时提示改用客户端配置 JSON。
- 不解析 VLESS 之外的协议（VMess/Trojan/SS 等），也不解析 XUN 未实现的传输与安全参数。
- 不把链接当作配置的唯一真相：链接是传输格式，落盘配置与 `validate` 仍是部署权威。

## 4. 规范与线格式

### 4.1 参数

| 参数 | 对应配置 | 说明 |
|---|---|---|
| `type` | `streamSettings.network` | `tcp`（别名 `raw`）、`ws`、`httpupgrade`、`xhttp` |
| `security` | `streamSettings.security` | `none`、`tls`、`reality` |
| `encryption` | VLESS 用户 `encryption` | 支持集内为 `none` |
| `flow` | VLESS 用户 `flow` | 如 `xtls-rprx-vision` |
| `sni` | `serverName` | TLS / REALITY 的 SNI |
| `fp` | `fingerprint` | uTLS ClientHello 指纹 |
| `alpn` | `alpn` | 逗号分隔 |
| `pbk` | REALITY `publicKey` | X25519 公钥 |
| `sid` | REALITY `shortId` | 0–8 字节短标识 |
| `spx` | REALITY `spiderX` | 爬虫路径参数（仅透传，rs 客户端不使用） |
| `pqv` | REALITY `mldsa65Verify` | **ML-DSA-65 公钥**；为空时不输出 |
| `path` | `ws`/`httpupgrade`/`xhttp` 的 `path` | 请求路径 |
| `host` | `ws`/`httpupgrade`/`xhttp` 的 `host` | Host 头 |
| `mode` | `xhttp` 的 `mode` | 缺省 `auto` |

参数名**大小写敏感**。顺序按标准不敏感；rs 固定导出顺序为 `type, security, encryption, flow, sni, fp, alpn, pbk, sid, spx, pqv, path, host, mode`，使同名输入产生稳定输出（可做字节级比较）。空值参数不输出，避免生成 `pqv=` 这类无意义字段。

### 4.2 `pqv` 的取值约束

- 值是 ML-DSA-65 公钥的 base64url 无填充编码，解码后必须恰好 1952 字节；其他长度视为无效链接（`xray_reality::config::validate_mldsa65_verify` 为唯一判定入口，客户端配置校验也用它）。
- 仅在 `security=reality` 时校验并写入客户端配置；`pqv` 出现在非 REALITY 链接中不生效（解析与重新序列化会保留该字段，但 REALITY 是它的唯一承载层）。
- 长度影响：`pqv` 值本身约 2603 字符，使一次 REALITY 链接从约 250 字符增至约 2.8 kB。这是协议固定成本，不通过压缩或引用规避。

### 4.3 编码

值按 RFC 3986 百分号编码；`+` 保持字面量（**不当空格解码**），因为 base64url 与路径中 `+` 合法且历史客户端会原样传递。解析顺序：先切 `#fragment`（remark，可能含 `?`/`&`），再切 `?query`，再对 authority 从最后一个 `@` 处切分 userinfo 与 `host:port`；IPv6 字面量按 `[...]` 识别。

## 5. 长链接的呈现（方案 A）

分享链接整体输出为一行，不做 `&` 边界硬折行：终端软换行不影响复制，硬折行会把链接切成多行而无法粘贴。超过 512 字符时追加一行提示，说明长度与二维码不可行，并指向 `--with-client` 生成的客户端配置 JSON。凭据摘要中的 `mldsa65Verify` 截断到 40 字符显示，完整值只出现在链接、客户端配置与服务端配置中。

选择理由：折行方案需要在每个 `&` 后插入换行，复制时需人工拼接，且不同终端对软/硬折行的处理不一致；截断或省略 `pqv` 会破坏「链接即完整交付物」的目标。二维码容量（约 2.9 kB 上限的常见实现，纠错等级下更低）无法容纳含 `pqv` 的链接，故不生成二维码。

## 6. 解析器范围与失败策略

解析器只接受它能够完整还原的输入，**明确拒绝**而非忽略：

- 非 `vless://` / `VLESS://` 方案。
- 未实现的传输：`kcp`/`mkcp`/`http`/`h2`/`quic`/`grpc`/`gun`，错误信息点名该传输并列出支持集。
- 未实现的参数：未知键、`headerType` 非 `none`、遗留 `security=xtls`。
- 重复参数（标准禁止重复；重复会让「谁生效」依赖实现细节）。
- REALITY 缺 `pbk`/`sni`/`fp`，或 REALITY 与 `ws`/`httpupgrade` 叠加（`StreamSettings::validate_transport` 的同一约束，提前到链接层报错）。
- 空 user id、缺端口、端口 0、畸形百分号转义。

一个「导入成功但静默丢掉安全参数」的解析器比直接失败更危险：用户会以为连接受保护。因此失败信息必须给出可操作的字段名。

`import` 的产物是单 SOCKS 入站 + 单 VLESS 出站 + `direct` 的最小客户端配置，`--socks-port` 指定本地端口，`-` 表示从 stdin 读链接，`--output` 落盘（缺省打印到 stdout）。写出前调用 `Config::compile()`，导入路径与启动路径共享同一校验。

## 7. Seed 复用入口

`genconfig` 提供两条与 `--post-quantum` 互斥的入口：

- `--mldsa65-seed-file <PATH>`：从文件读 seed（`-` 为 stdin）；推荐方式，避免密钥进入 shell 历史与进程列表。
- `--mldsa65-seed <SEED>`：直接传值，保留兼容性与单命令便利；会打印与 `--private-key` 相同性质的提示。

seed 按既有 base64 变体归一规则解码（尾部换行由解码前的 `trim` 处理），再确定性派生 `mldsa65Verify` 写入客户端配置与 `pqv`。使用场景：服务端已按 `mldsa65Seed` 上线，只需补发或重发客户端链接；此时重新随机生成 seed 会使链接永久失配。

## 8. 客户端兼容矩阵

`pqv` 是较新的标准增补，生态支持不一致。链接交付前应确认客户端在矩阵内：

| 客户端 | 导入 `pqv` | 导出 `pqv` |
|---|---|---|
| v2rayN | 支持（`BaseFmt.cs` 解析 `pqv`） | 支持 |
| v2rayNG | 支持（`FmtBase.kt` 读取/写出 `pqv`） | 支持 |
| 3x-ui | 支持 | 支持 |
| mihomo / Clash Meta 系 | **丢弃** | 不输出 |
| NekoBox / Nekoray | **丢弃** | 不输出 |
| Hiddify | **丢弃** | 不输出 |
| Marzban | **丢弃** | 不输出 |
| subconverter | **丢弃** | 不输出 |

「丢弃」意味着客户端能连上 REALITY 但不校验 `mldsa65Verify`：服务端若开启 ML-DSA-65，连接会在握手阶段失败；服务端未开启时功能可用但失去后量子校验。对这类客户端应交付 `--with-client` 的配置 JSON（前提是该客户端支持 `mldsa65Verify` 字段），或直接更换客户端。

## 9. 验收与测试指针

行为由测试表达，不在此声明状态：

- 编解码单元测试当前 NOT-RUN（当前树无对应测试；实现见 `crates/xray-bin/src/share.rs`）。
- 端到端当前 NOT-RUN（当前树无 share link import e2e）。
- 链接有效性判据：解码后的 `pqv` 等于服务端 `mldsa65Seed` 派生的公钥；`import` 产物必须通过 `Config::compile()`；`--share-only` 的标准输出恰好一行且以 `vless://` 开头。
- 生成器回归当前 NOT-RUN（当前树无 genconfig 测试）。
