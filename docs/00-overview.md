# XUN · 巽

*Be the wind.*

> 项目概述文档

## 1. 项目简介

**XUN** 是一个使用 Rust 语言实现的高性能网络代理框架，专注于实现 xray-core 中的 REALITY 协议。项目以与 xray-core 字节级互通为正确性判据，在 Tokio 异步运行时上构建，借助 Rust 所有权系统消除内存安全漏洞，并按 Cargo workspace 组织为职责单一的 crate 以保持可扩展性；性能以与 xray-core 的同轮双后端对照为准。

### 1.1 项目目标

- **高性能**: Tokio 异步运行时；性能以与 xray-core 的同轮双后端对照为准
- **内存安全**: 借助 Rust 的所有权系统，消除内存安全漏洞
- **模块化**: Cargo workspace，7 个职责单一的 crate
- **协议兼容**: 以与 xray-core 字节级互通为正确性判据，验证入口 `scripts/verify.sh`

### 1.2 REALITY 协议优势

REALITY 是 XTLS 项目推出的新一代安全传输协议；相比传统 TLS 的优势：服务端指纹消除、免自有证书、抗证书链攻击、中间人区分。

## 2. 技术栈

### 2.1 核心依赖

本项目为 Cargo workspace，依赖统一声明于根 `Cargo.toml` 的 `[workspace.dependencies]`，各 crate 按需引用。主要依赖如下：

| 组件 | 依赖 | 用途 |
|------|-----|------|
| 异步运行时 | `tokio` | 高性能异步 I/O |
| TLS 协议栈 | 自研 `crates/xray-tls` | TLS 1.3 握手消息解析与构造、REALITY 握手（**不依赖** `rustls`/`ring`/`aws-lc-rs`） |
| 密码学原语 | `x25519-dalek` / `ed25519-dalek` / `aes-gcm` / `chacha20poly1305` / `hkdf` / `hmac` / `sha2` | 加密、签名与密钥派生（封装于 `crates/xray-crypto`） |
| CLI | `clap` | 命令行参数解析（xray-bin） |
| 配置生成 | `dialoguer` / `console` / `uuid` | `genconfig` 交互式配置生成 |
| 序列化 | `serde` / `serde_json` | 配置解析 |
| 日志 | `tracing` / `tracing-subscriber` | 结构化日志 |
| 错误处理 | `thiserror` / `anyhow` | 错误类型定义与传播 |
| HTTP/2 | `h2` / `http` | gRPC StatsService wire 层（xray-proxy 控制面） |

> 注意: 后量子依赖为 RustCrypto `ml-kem`（纯 Rust）用于 ML-KEM-768 混合密钥交换（见 §2.3）；ML-DSA-65 由 RustCrypto `ml-dsa` 实现（纯 Rust）。

### 2.2 支持的密码套件

- TLS_AES_128_GCM_SHA256
- TLS_CHACHA20_POLY1305_SHA256

### 2.3 支持的密钥交换

- **X25519**: 基于 `x25519-dalek`
- **X25519MLKEM768 (后量子混合)**: RustCrypto `ml-kem` + `x25519-dalek`；共享密钥为 ML-KEM ‖ X25519 明文拼接 64 字节

## 3. 项目结构

```text
xun/
├── Cargo.toml                  # workspace 根配置（统一版本与依赖管理）
├── crates/                     # workspace 成员（共 7 个 crate）
│   ├── xray-crypto             # 密码学原语封装（AEAD / ECDH / KEM / HKDF / HMAC / Ed25519）
│   ├── xray-tls                # TLS 1.3 握手消息解析与构造
│   ├── xray-reality            # REALITY 协议实现（认证、证书、回落）
│   ├── xray-transport          # 传输层（TCP 等）
│   ├── xray-proxy              # 代理核心（入站 / 出站、路由）
│   ├── xray-vless              # VLESS 协议
│   └── xray-bin                # 可执行程序 `xun`（CLI、配置加载、genconfig）
├── configs/                    # 示例配置
│   ├── server/                 # 服务端配置（reality.json、reality-interop.json）
│   ├── client/                 # 客户端配置（socks-reality.json、interop.json）
│   ├── gateway/                # 代理网关与透明网关模板
│   ├── systemd/                # systemd unit 模板（非 root、无 capabilities）
│   └── examples/               # 其他示例配置（basic.json、vless.json 等）
├── INSTALL.md                  # 公开发行说明与入口
└── docs/                       # 项目文档（见第 5 节）
```

## 4. 快速开始

### 4.1 构建项目

公开发行目标为 `eno7ee/xun`，可下载的产物以其 Releases 页面为准。

```bash
# 克隆公开仓库
git clone https://github.com/eno7ee/xun.git
cd xun

# 构建 release 版本
cargo build --locked --release -p xray-bin

# 查询互通测试入口，不执行测试
scripts/verify.sh --matrix --json

# 运行不依赖互通二进制的快车道
scripts/verify.sh --profile=fast
```

构建产物为 `target/release/xun`（由 `crates/xray-bin` 提供）。

### 4.2 命令行用法

`xun` 的子命令（基于 `crates/xray-bin/src/main.rs`，可用 `xun --help` 查看）：

```bash
# 查询二进制能力及子命令参数
xun capabilities --json
xun capabilities --command 'config diff' --json-v1

# 创建新配置并运行（run 为默认子命令，可省略）
xun -c config.json init
xun -c config.json run

# 校验配置文件（--json 机器可读；--strict 警告视为失败；--compat 兼容性差异）
xun -c configs/server/reality.json validate
xun -c configs/server/reality.json validate --json --strict --compat

# 查看归一化配置（默认脱敏）与比较语义差异（第二份配置需已存在）
xun -c configs/server/reality.json config show --json
xun config diff configs/examples/server-basic.json configs/server/reality.json --impact --json-v1

# 只读诊断环境、权限、依赖与配置问题
xun -c configs/server/reality.json doctor --json

# 查询本机回环管理接口的运行状态（需要 api.listen；仓库模板未启用，会返回 api_not_configured）
xun -c configs/server/reality.json status

# 生成 REALITY X25519 密钥对
xun genkey

# 一键 / 交互式生成服务端配置
xun genconfig -i

# 导入分享链接为客户端配置；解释选路决策
xun import 'vless://...' --output client.json
xun -c configs/client/socks-reality.json explain --to example.com:443 --inbound socks-in
```

### 4.3 基本配置示例

以下示例基于 `configs/` 下的真实配置，字段与 `crates/xray-bin/src/config.rs` 的定义一致（JSON 中的注释仅为说明，使用时请删除）。

服务端（`configs/server/reality.json` 风格）：

```json
{
  "log": { "loglevel": "debug" },
  "inbounds": [{
    "listen": "0.0.0.0",
    "port": 443,
    "protocol": "vless",
    "settings": {
      "clients": [{ "id": "12345678-1234-1234-1234-123456789abc" }],
      "decryption": "none"
    },
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {
        "dest": "addons.mozilla.org:443",
        "serverNames": ["addons.mozilla.org"],
        "privateKey": "<genkey 生成的私钥 Base64>",
        "shortIds": ["", "abcd1234"]
      }
    },
    "tag": "vless-reality-in"
  }],
  "outbounds": [{ "protocol": "freedom", "settings": {}, "tag": "direct" }]
}
```

客户端（`configs/client/socks-reality.json` 风格）：

```json
{
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": 10808,
    "protocol": "socks",
    "tag": "socks-in"
  }],
  "outbounds": [{
    "protocol": "vless",
    "settings": {
      "vnext": [{
        "address": "127.0.0.1",
        "port": 443,
        "users": [{
          "id": "12345678-1234-1234-1234-123456789abc",
          "flow": ""
          // "flow": "xtls-rprx-vision" —— 可选的 XTLS Vision 流控
        }]
      }]
    },
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {
        "serverNames": ["addons.mozilla.org"],
        "publicKey": "<genkey 生成的公钥 Base64>",
        "shortIds": ["abcd1234"],
        "fingerprint": "chrome"
      }
    },
    "tag": "vless-reality-out"
  }]
}
```

## 5. 文档索引

### 5.1 参考文档

| 文档 | 描述 |
|------|------|
| [01-reality-protocol.md](./01-reality-protocol.md) | REALITY 协议深度分析（原理、流程、安全性） |
| [01a-protocol-details.md](./01a-protocol-details.md) | 协议实现细节补充（字节级事实登记，兼容性关键） |
| [02-architecture.md](./02-architecture.md) | 系统架构设计 |
| [03-core-modules.md](./03-core-modules.md) | 核心模块详细设计 |
| [metrics.md](./metrics.md) | 性能与资源验收判据、测量口径与复现命令 |
| [06-compatibility.md](./06-compatibility.md) | 兼容性测试方案 |
| [release.md](./release.md) | 正式版准备、跨仓库发行、下载与镜像验收、失败恢复 |
| [deploy/reality-server.md](./deploy/reality-server.md) | REALITY 服务端生成、校验、systemd 托管与回滚 |
| [deploy/proxy-gateway.md](./deploy/proxy-gateway.md) | 常规代理网关部署与排障 |
| [deploy/tproxy-gateway.md](./deploy/tproxy-gateway.md) | Linux 透明网关部署与清理 |
| [deploy/container.md](./deploy/container.md) | Docker 镜像、Compose 部署与回滚 |

API 文档通过 `cargo doc` 生成，仓内不维护手写 API 参考。

### 5.2 设计文档

`docs/design/` 下的设计文档记录设计动机、算法、与 xray-core 的行为差异和测试指针。

| 文档 | 描述 |
|------|------|
| [design/accept-loop-hardening.md](./design/accept-loop-hardening.md) | accept 循环退避加固与入站连接数上限 |
| [design/balancer.md](./design/balancer.md) | 出站负载均衡 / failover：balancer |
| [design/config-validation-issues-and-live-explain.md](./design/config-validation-issues-and-live-explain.md) | 结构化配置校验与诊断（validate/config show/diff/doctor）与运行实例选路解释 |
| [design/control-plane-api.md](./design/control-plane-api.md) | 控制面 API（stats 与 /status） |
| [design/deployment-paths.md](./design/deployment-paths.md) | 三场景部署路径 |
| [design/dns-hijack.md](./design/dns-hijack.md) | DNS 出站劫持：protocol:"dns" 出站 |
| [design/dns.md](./design/dns.md) | DNS 模块与 freedom domainStrategy |
| [design/dokodemo-tproxy.md](./design/dokodemo-tproxy.md) | 透明入站：dokodemo-door + TPROXY/REDIRECT/MITM/unix |
| [design/failure-stages.md](./design/failure-stages.md) | 故障阶段分类与诊断日志 |
| [design/fakedns.md](./design/fakedns.md) | FakeDNS |
| [design/fallback-demux.md](./design/fallback-demux.md) | REALITY 回落分流 |
| [design/freedom-final-rules.md](./design/freedom-final-rules.md) | freedom FinalRule 默认黑洞 |
| [design/geo-perf.md](./design/geo-perf.md) | geo 路由性能 |
| [design/geo-routing.md](./design/geo-routing.md) | geoip/geosite 路由 |
| [design/grpc-stats-service.md](./design/grpc-stats-service.md) | gRPC StatsService 兼容层 |
| [design/handshake-idle-timeouts.md](./design/handshake-idle-timeouts.md) | 握手与空闲超时体系 |
| [design/lifecycle-shutdown.md](./design/lifecycle-shutdown.md) | 生命周期与优雅停机 |
| [design/mux-cool.md](./design/mux-cool.md) | mux.cool 多路复用与会话关闭可靠性 |
| [design/operational-quality-compass.md](./design/operational-quality-compass.md) | 运行质量设计罗盘 |
| [design/post-auth-violations.md](./design/post-auth-violations.md) | 已认证流量违规行为矩阵 |
| [design/reality-fallback-auth.md](./design/reality-fallback-auth.md) | REALITY 认证前回落：坏 UUID 走 fallbacks 表 |
| [design/resource-contract.md](./design/resource-contract.md) | 资源上限契约 |
| [design/route-explain.md](./design/route-explain.md) | 选路决策解释 explain |
| [design/routing-strategy.md](./design/routing-strategy.md) | 路由 domainStrategy 与 protocol 维度 |
| [design/security-interop-verification.md](./design/security-interop-verification.md) | 安全与互通的持续验证方法论 |
| [design/share-link-pqv.md](./design/share-link-pqv.md) | VLESS 分享链接与后量子验证密钥 `pqv` |
| [design/sniffing.md](./design/sniffing.md) | 入站流量嗅探 |
| [design/stress-soak.md](./design/stress-soak.md) | 10k 并发压测 + soak 长跑 |
| [design/udp-over-mux-xudp.md](./design/udp-over-mux-xudp.md) | UDP over mux / XUDP |
| [design/utls-support.md](./design/utls-support.md) | uTLS 指纹模拟 |
| [design/verification-matrix.md](./design/verification-matrix.md) | 分层验证矩阵方法论 |
| [design/xhttp-transport.md](./design/xhttp-transport.md) | XHTTP 传输 |
| [design/xtls-vision.md](./design/xtls-vision.md) | XTLS Vision 流控 |

## 6. 许可证

XUN 采用 MIT 许可证。运行 `xun --license` 可查看完整的版权和许可声明。

## 7. 致谢

- [XTLS/Xray-core](https://github.com/XTLS/Xray-core) — REALITY 协议与参考实现
- 其余开源依赖见根 `Cargo.toml`
