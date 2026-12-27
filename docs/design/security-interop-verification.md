# 安全与互通的持续验证

> fuzz target 清单与运行方法见 `fuzz/README.md`。

## 1. 背景与设计目标

### 1.1 验证面

- **fuzz**：`fuzz/` 为独立 workspace（nightly + libFuzzer，主构建保持 stable）；target 清单与各目标暴露面理由的准入表见 `fuzz/README.md`。harness 只检测崩溃/挂死/OOM/泄漏，不判定解析语义对错。
- **负例**：TLS 层 `crates/xray-tls/tests/malformed_handshake.rs`（ClientHello/ServerHello 截断、长度字段撒谎等，契约「错误或解析结果，绝不 panic」）；REALITY 认证负例（`xray-reality/src/auth.rs` 内联单测：ShortId/时间窗校验、session_id AAD 绑定）；VLESS 层无效 UUID；e2e 层垃圾字节注入、ws 升级错配、XHTTP 变体容错当前 NOT-RUN（当前树无对应入口）；XHTTP 的坏 path 由 `xhttp_interop.rs` 覆盖。
- **差分**：黑盒 e2e 级——`fingerprint_golden.rs` 用 pinned xray-core 抓 uTLS ClientHello 与 xray-tls 三预设做归一化字节级金标；`geo_real_assets.rs` rs↔core 探针对照；回落中继字节透明对照 NOT-RUN（当前树无对应入口）。协议级（字节 → 解析语义）的往返性质与差分由本方案的 harness 承载（§2.1、§2.3）。
- **往返性质的成对前提**：VLESS 请求/响应头（`xray-vless/src/protocol.rs` `write_to` × 同文件 `parse`）、VLESS addons（`addons.rs` `encode`/`parse`）、mux 帧（`mux.rs` `FrameMetadata::encode` × `parse_frame`）、VLESS UDP datagram（`udp.rs` `encode_datagram`/`parse_datagram`）均有序列化与解析两侧，roundtrip 断言无须新写协议代码。X.509（`xray-tls/src/x509/`）仅有解析侧——「链构建」指验证链组装而非序列化；其往返表述为「PEM/DER 解析一致 + 重解析语义字段保持」，构建侧是 `crates/xray-tls/tests/fixtures/pki` fixture PKI（生成器 `crates/xray-tls/tests/pki/main.go`）。

### 1.2 目标与用户场景

- **维护者**：改动协议面时有可执行的验证配套（往返性质、fuzz target、golden 向量），缺陷在合并前暴露而不是在互通事故后。
- **审阅者**：安全结论可追溯到实际执行的检查。
- **运行者**：版本兼容矩阵回答「哪个上游版本、哪个行为面」的问题，而不是只回答「当前 pin 通不通」。

### 1.3 非目标

- 不改任何协议字节与运行时行为；产出为测试代码、fuzz target、向量与文档。
- GitHub Actions 不下载或运行 xray-core。跨实现互通、fuzz、审计和性能验证在本地执行。
- 不做漏洞扫描、渗透测试，不推断漏洞状态。
- 不以延长 fuzz 时间替代 oracle。
- 不新增运行时依赖；cargo-fuzz 工具链安装见 `fuzz/README.md`，仅测试工作流使用。

## 2. 方法论

### 2.1 往返性质测试

对 §1.1 列出的结构建立 roundtrip 断言：合法输入 parse(encode(x)) 全字段相等；越界/畸形输入走解析错误路径，绝不 panic。X.509 按其解析侧 API 落为「PEM→DER→重解析」往返（构建侧为 `crates/xray-tls/tests/fixtures/pki` fixture PKI，测试运行期不生成证书）。覆盖要求：每结构至少覆盖合法、截断、长度字段撒谎三类输入。

行为钉子：`crates/xray-vless/tests/roundtrip.rs`（请求头命令×地址族矩阵、mux 帧全形状、addons 往返、逐前缀截断、长度撒谎）；X.509 的 PEM→DER→重解析、逐前缀截断、SEQUENCE 长度撒谎、格式错配负例当前 NOT-RUN（当前树无对应入口）。复现：`cargo nextest run -p xray-vless -p xray-tls`。

### 2.2 fuzz 认证后目标

`vless_ingress`（VLESS 请求/addons/响应解析）、`mux_frames`（`parse_frame`/`parse_packet_frame` 流式双入口，每入口 64 帧上限防挂死）、`x509_der`（`Certificate::from_der` + 全部惰性 SAN/扩展访问器）、`record_decrypt`（输入首字节 selector 选 AEAD 套件，固定测试密钥构造 `RecordDecryptor`，记录头由 selector 合成）四个 target 进 `fuzz/Cargo.toml`，各附暴露面理由（准入表见 `fuzz/README.md`）。`record_decrypt` 不跑真实握手：固定测试密钥直取保证 harness 确定性，不触碰密钥调度路径；无密钥攻击者的失败路径即主行为。种子入库 `fuzz/seeds/<target>/`；发现崩溃按 `fuzz/README.md` triage 路径处理（真缺陷修复 + 回归种子；harness 过度断言修 harness）。

### 2.3 参考实现差分向量

从 pinned xray-core 采集线级字节（VLESS 请求头、mux 帧序列、VLESS UDP datagram），固化为 golden 向量入库 `crates/xray-vless/tests/vectors/`；常驻断言 `crates/xray-vless/tests/golden_vectors.rs`（`include_str!` 嵌入向量，逐字段断言语义，不依赖 core 二进制）。UDP 数据报采集需对 pinned core 设 `XRAY_CONE_DISABLED=true`：默认 cone 模式下 v26.10.17 源码行为把非 53/443 的 UDP 请求改写为 `v1.mux.cool:666` XUDP 形态，666 形态由 `xudp_interop.rs` 黑盒覆盖。向量仅含共享 interop 测试凭据，无其他密钥材料。

### 2.4 版本化互通矩阵

兼容性以矩阵组织：行 = 行为面（协议互通/配置接受/错误行为），列 = 上游版本；起步列 v26.11.9。每格附运行入口或显式 NOT-RUN。补历史版本列前须先登记旧版本二进制的资产负担。

### 2.5 验收纪律

「协议改动带正负例、影响说明、参考对照」由 `AGENTS.md` 门禁（协议改动以双向 interop 为完成定义）、金标与负例套件不回退规则共同承载。「自研 TLS 的安全结论不由互通成功单独推导」：解析语义正确性由往返性质（§2.1）与差分向量（§2.3）判定，互通成功单独不构成安全结论。

## 3. 失败与安全边界

- 向量与 fuzz 种子只用测试凭据；入库断言排除真实密钥材料。
- `fuzz/corpus/`、`fuzz/artifacts/` 不入库，精选种子入库；崩溃 triage 沿 `fuzz/README.md` 路径，验证失败不阻塞主构建（fuzz workspace 隔离已保证）。
- 认证墙后路径的 harness 不得打印密钥、认证数据或载荷。
- 矩阵为文档面：矩阵每格必须可追溯到运行入口，无证据只允许 NOT-RUN。
- 全部工作不改协议与回落行为；需要行为变更时停止对应工作，另行设计再实施。

## 4. 依赖与验证环境

- 往返性质与 fuzz：nightly 工具链 + cargo-fuzz（安装见 `fuzz/README.md`）；无特权要求；节奏：改动覆盖面解析器后 ≥30 分钟一轮，每月例行一轮。
- 差分向量与互通矩阵：pinned xray-core v26.11.9 二进制（`xray-core-bin/xray`，可被 `XRAY_CORE_BIN` 覆盖）；缺失时 fail loud。
- 复现入口：`scripts/verify.sh --profile=full`（含互通层）。
