# fuzz — 前门解析器的 cargo-fuzz harness

独立的 cargo workspace,**不是**根 workspace 成员:fuzzing 需要 nightly 工具链与
libFuzzer,主构建保持 stable、不受影响。根 workspace 的
`cargo nextest run --workspace` 不覆盖本目录。

harness 与 crate 内部入口的衔接:

- **类型检查进门禁**:`scripts/verify.sh --profile=fast` 在 stable 上对全部 target
  执行 `cargo check --locked --manifest-path fuzz/Cargo.toml --bins`,只做类型
  检查,不运行模糊测试;失败时 `failed_step` 为 `fuzz_harness`,`error_code` 为
  `FUZZ_HARNESS_FAILED`。实际运行模糊测试仍需下文的 nightly 与 cargo-fuzz。
- **窄出口**:target 用到的 crate 内部入口,经对应 crate 根部的 `fuzzing` 模块
  转出(现有 `xray_proxy::fuzzing`、`xray_transport::fuzzing`)。该模块由
  `fuzzing` feature 门控,只在 `fuzz/Cargo.toml` 启用,生产构建不编译这些出口。

## 覆盖范围与准入标准

REALITY 的威胁模型决定了任意扫描器都会把字节打进**认证前**入口(P0);
`panic = "abort"`(根 Cargo.toml release profile)意味着任何一处 panic 都是
全进程 DoS。认证墙之后的解析器(P1)敌意程度低半档,但代理同时作为客户端
运行,敌意或被攻破的上游对端是现实的认证后字节来源:

| 目标 | 覆盖的解析面 | 暴露理由 |
|------|--------------|----------|
| `client_hello` | TLS 记录帧界定(`complete_record_len`)+ `ClientHello::parse` | REALITY 前门,认证前任意输入 |
| `plain_inbound_heads` | HTTP/1.1 请求头(`parse_http_head`,http inbound 与 ws/httpupgrade 共用)+ SOCKS5 请求解析(`parse_socks5_destination`) | plain 入站,认证前任意输入 |
| `vless_ingress` | VLESS 请求(`VlessRequest::parse`)+ addons(`VlessAddons::parse`)+ 响应(`VlessResponse::parse`) | 代理同时作为客户端,认证后对端字节同样敌意 |
| `mux_frames` | mux/XUDP 帧解析(`parse_frame` / `parse_packet_frame`,流式) | 多路复用流内容由远端对端逐帧决定,认证后敌意输入 |
| `x509_der` | X.509 DER 解析(`Certificate::from_der`)+ 惰性 SAN/扩展访问器 | 对端证书 DER 完全由对端控制,server/client 双路径 |
| `record_decrypt` | TLS 1.3 记录解密(`RecordDecryptor::decrypt`,harness 内固定测试密钥,不跑真实握手) | 无密钥攻击者控制全部密文与记录头,失败路径即主行为 |

新增目标须在 fuzz/Cargo.toml 附暴露面理由。

已知边界:fuzz 只测崩溃 / 挂死 / OOM / 泄漏,不判定解析语义对错。解析语义
正确性由往返性质测试(`crates/xray-vless/tests/roundtrip.rs`、
`crates/xray-tls/tests/x509_roundtrip.rs`)与参考实现差分向量
(`crates/xray-vless/tests/golden_vectors.rs`)承载。

## 安装(一次性)

```bash
rustup toolchain install nightly --profile minimal
cargo +nightly install cargo-fuzz --locked
```

## 运行

```bash
# 构建(仓库根)
cargo +nightly fuzz build

# 例行运行(仓库根;first 目录=可写主语料,second 目录=只读种子)
cargo +nightly fuzz run client_hello fuzz/corpus/client_hello fuzz/seeds/client_hello -- -max_total_time=1800
cargo +nightly fuzz run plain_inbound_heads fuzz/corpus/plain_inbound_heads fuzz/seeds/plain_inbound_heads -- -max_total_time=1800

# 快速冒烟(秒级)
cargo +nightly fuzz run client_hello -- -max_total_time=30
```

大输入 soak 加 `-max_len`:`client_hello` 65536;`plain_inbound_heads` 20480
(高于 `MAX_HANDSHAKE_HEAD` 的 16KiB);`mux_frames` 65536;`x509_der` 与
`record_decrypt` 20480(后者高于 `MAX_PLAINTEXT_SIZE` + tag 的 16400)。

`x509_der` 的 cov 输出按 corpus 重放口径读取:

```bash
cargo +nightly fuzz run x509_der fuzz/corpus/x509_der fuzz/seeds/x509_der -- -runs=0 -max_len=20480
```

语料目录(`fuzz/corpus/`)与崩溃产物(`fuzz/artifacts/`)不入库;精选种子在
`fuzz/seeds/<target>/`,入库,保证每次运行从深层路径出发。种子内容:合法 VLESS
请求头(tcp_ipv4/udp_domain_vision/mux_form)、XUDP golden 帧、AEAD selector +
垃圾密文与最小边界、fixture PKI(`crates/xray-tls/tests/fixtures/pki/`)解出的 DER。

## triage

崩溃时 libFuzzer 把触发输入写到 `fuzz/artifacts/<target>/crash-*`,并打印
复现命令。处理路径:

1. 复现:`cargo +nightly fuzz run <target> fuzz/artifacts/<target>/crash-<digest>`;
2. 判定:真缺陷 → 在对应 crate 修复(解析器契约是"错误或解析结果,绝不
   panic",见 `ClientHello::parse` 文档),并把该输入复制进 `fuzz/seeds/<target>/`
   固化为回归种子;harness 过度断言 → 修 harness;
3. 挂死/超时同理(libFuzzer 以 `-timeout` 缺省 1200s 检测,输入落
   `oom-*`/`timeout-*` 文件)。

节奏建议:改动任一覆盖面解析器后跑一轮(≥30 分钟),每月例行一轮。
