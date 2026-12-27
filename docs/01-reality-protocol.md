# REALITY 协议深度分析

> 协议分析文档
> 行为对齐目标：xray-core v26.10.17（源码参考树）

本文档从原理层面分析 REALITY 协议：设计目标、握手流程、认证机制、回落与真实证书路径行为、安全性；session_id 明文布局、AES-GCM 参数、临时证书字节结构、MLKEM768 KeyShare 布局等字节级细节由金标测试与实现承载，本文不展开。

## 1. 协议概述

REALITY 是由 XTLS 项目开发的新一代安全传输协议，基于 TLS 1.3 进行深度定制。其核心创新在于**消除服务端 TLS 指纹特征**，同时保持与标准 TLS 1.3 的兼容性。

### 1.1 设计目标

- **指纹消除**: 服务端对外呈现为目标网站的真实 TLS 特征
- **无需证书**: 不需要自有域名和 TLS 证书
- **前向保密**: 保持 TLS 1.3 的前向保密特性
- **抗攻击**: 证书链攻击无效，可检测中间人攻击
- **高性能**: 最小化额外开销

### 1.2 核心概念

| 概念 | 描述 |
|------|------|
| **目标网站 (Target)** | 用于伪装的真实网站，如 `example.com` |
| **认证密钥 (AuthKey)** | 通过 ECDH 派生的认证密钥 |
| **临时可信证书** | 服务端生成的特殊证书，客户端可验证 |
| **ShortId** | 用于区分不同客户端的短标识符 |
| **真实证书路径** | 收到真证书时报错断连（xray-core v26.10.17 行为一致） |

## 2. 协议工作原理

### 2.1 整体流程

```text
┌─────────┐                                   ┌─────────┐
│  Client │                                   │  Server │
└────┬────┘                                   └────┬────┘
     │                                             │
     │  1. ClientHello (含加密的认证信息)          │
     │────────────────────────────────────────────>│
     │                                             │
     │              2. 验证 ClientHello            │
     │                     ├─ 验证通过: 生成临时证书
     │                     └─ 验证失败: 转发到目标网站
     │                                             │
     │  3. ServerHello + 临时可信证书              │
     │<────────────────────────────────────────────│
     │                                             │
     │  4. 客户端验证证书                          │
     │     ├─ 临时可信证书: 连接建立               │
     │     ├─ 真实证书: 报错断连           │
     │     └─ 无效证书: 断开连接                   │
     │                                             │
     │  5. 加密数据传输                            │
     │<───────────────────────────────────────────>│
     │                                             │
```

### 2.2 ClientHello 结构

REALITY 客户端在标准 TLS 1.3 ClientHello 中嵌入认证信息：

```text
ClientHello
├── legacy_version: 0x0303 (TLS 1.2)
├── random: 32 bytes
│   ├── [0:20]  - 真随机数 (用作 HKDF salt)
│   └── [20:32] - 真随机数 (用作 AES-GCM nonce)
├── session_id: 32 bytes (AES-256-GCM 加密输出: 16 字节密文 + 16 字节认证标签)
├── cipher_suites: [...]
└── extensions:
    │   ├── supported_versions: [TLS 1.3]
    │   ├── key_share: X25519 + X25519MLKEM768（见 2.3；xray-core ≥ v26.10.17 服务端强制要求携带该 share）
    ├── server_name: 目标网站域名
    └── ...
```

session_id 明文为版本号、时间戳、ShortId，经 AES-256-GCM 加密为 16 字节密文 + 16 字节认证标签。

### 2.3 认证密钥派生

```text
┌──────────────────┐
│ Client ECDH Key  │
│ (Ephemeral)      │
└────────┬─────────┘
         │
         │ ECDH
┌──────────────────┐   ┌──────────────┐
│ Server PublicKey │──>│ SharedSecret │
│   (Configured)   │   └──────┬───────┘
└──────────────────┘          │
                              │ HKDF-SHA256
                              │ salt: random[0:20]
                              │ info: "REALITY"
                              ▼
                    ┌──────────────────┐
                    │     AuthKey      │
                    │    (32 bytes)    │
                    └──────────────────┘
```

AuthKey 由客户端临时 ECDH 私钥与服务端配置的静态 X25519 公钥协商出共享密钥，再经 HKDF-SHA256 派生。它同时用于 session_id 加解密与临时证书签名验证，是客户端身份认证的根。

## 3. 服务端处理流程

### 3.1 ClientHello 验证

服务端收到 ClientHello 后执行以下验证：

```text
1. 提取 session_id 和 random
2. 使用配置的私钥与客户端 key_share 进行 ECDH
3. 派生 AuthKey
4. 使用 AuthKey 解密 session_id
5. 验证:
   ├── 版本号是否在允许范围内
   ├── 时间戳是否在允许偏差内
   ├── ShortId 是否在配置列表中
   └── AES-GCM 认证标签是否正确
```

### 3.2 证书生成

验证通过后，服务端生成临时可信证书。其要点：证书主体携带临时 Ed25519 公钥，将标准签名字段替换为 `HMAC-SHA512(AuthKey, Ed25519PublicKey)`，客户端用相同 AuthKey 即可验证而无需任何 CA；ML-DSA-65 后量子签名为协议侧可选特性（RustCrypto `ml-dsa`，经证书扩展携带）。

### 3.3 回落处理

验证失败时，服务端将连接转发到目标网站：

```text
验证失败 ──> 建立到目标网站的连接 ──> 双向转发数据
                │
                └─ 可选: 按 limitFallbackUpload/Download 限速
```

对外观察者的视角：REALITY 服务端与目标网站行为一致，无法区分连接是被服务还是被转发。

## 4. 客户端验证流程

### 4.1 证书类型判断

```text
收到证书
    │
    ├─ PublicKey 是 Ed25519?
    │   │
    │   ├─ 是 ──> 验证 HMAC 签名
    │   │           │
    │   │           ├─ 签名正确 ──> 临时可信证书 ──> 连接建立
    │   │           │
    │   │           └─ 签名错误 ──> 真实证书 ──> 报错断连
    │   │
    │   └─ 否 ──> 真实证书 ──> 报错断连
    │
    └─ 证书链验证失败 ──> 无效证书 ──> 断开连接
```

### 4.2 真实证书路径（原"Spider 模式"）

当客户端收到真实证书时，表明可能存在以下情况：
- 服务端拒绝了 ClientHello
- 中间人重定向到目标网站
- 证书链攻击

处理方式为**报错断连，不建立代理连接**。xray-core 的 Spider 爬虫伪装确实存在，触发条件是证书校验失败（`!uConn.Verified`）。此时 core 的 `UClient` 先在**同一条 TLS 连接**上向目标站点发起一轮 HTTP/2 爬取：以 `spiderX` 路径为起点 GET，解析页面链接，按 `spiderY` 参数随机并发并携带 Cookie 模拟浏览器节奏，连接保持打开；爬取协程启动、随机延迟后才返回 `REALITY: processed invalid connection`（reality.go，v26.10.17）。XUN 有意跳过爬取，校验失败即直接断连；这一可观测差异（core 的认证失败路径会对目标站点产生真实请求，rs 不会）是登记的行为差异。

## 5. 密钥交换详解

### 5.1 X25519 密钥交换

标准的 Curve25519 ECDH：

```text
Client:
  private_key_c = random(32)
  public_key_c = X25519(private_key_c, basepoint)

Server:
  private_key_s = random(32)
  public_key_s = X25519(private_key_s, basepoint)

Shared Secret:
  shared = X25519(private_key_c, public_key_s)
         = X25519(private_key_s, public_key_c)
```

### 5.2 X25519MLKEM768 混合密钥交换

后量子安全的混合方案：共享密钥为 ML-KEM-768 共享与 X25519 共享的明文拼接（各 32 字节，共 64 字节，无额外 HKDF-Extract，直接进入 TLS 1.3 密钥调度），客户端 KeyShare 为 ML-KEM-768 封装密钥 + X25519 公钥，服务端 KeyShare 为 ML-KEM-768 密文 + X25519 公钥。互通行为由 `crates/xray-reality/tests/xray_rs_client_test.rs` 的 rs→core 握手覆盖；独立 ML-KEM 互通入口当前 NOT-RUN。

## 6. 安全性分析

### 6.1 抗指纹识别

| 检测方法 | REALITY 应对 |
|----------|--------------|
| TLS 指纹 | 模拟真实浏览器 ClientHello（预设指纹模拟支持 Chrome/Firefox/Safari） |
| 证书特征 | 无自有证书，使用目标网站证书 |
| 握手时序 | 与正常 TLS 1.3 一致 |
| 流量特征 | 配合 XTLS Vision 消除特征 |

### 6.2 抗中间人攻击

```text
攻击场景              REALITY 响应
─────────────────────────────────────────
被动监听              无法解密，与正常 TLS 相同
主动中间人            客户端检测到真证书，报错断连
证书链攻击            临时证书不依赖 CA，攻击无效
重放攻击              时间戳验证 + 一次性 ECDH
```

### 6.3 前向保密

每次连接使用临时 ECDH 密钥对，即使长期密钥泄露，历史会话仍然安全。

## 7. 与 Rust 实现的映射

| 协议组件 | Rust 实现 | 说明 |
|----------|-----------|------|
| TLS 1.3 握手 | 自研 `crates/xray-tls` | 不依赖 rustls，自行解析/构造握手消息 |
| X25519 ECDH | `xray-crypto`（基于 `x25519-dalek`） | AuthKey 派生 |
| AES-256-GCM | `xray-crypto`（基于 `aes-gcm`） | 使用完整 32 字节 AuthKey |
| HMAC-SHA512 | `xray-crypto`（基于 `hmac` + `sha2`） | 证书签名 |
| Ed25519 签名 | `xray-crypto`（基于 `ed25519-dalek`） | 临时证书公钥 |
| ML-KEM-768 | `xray-crypto`（基于 RustCrypto `ml-kem`） | 混合密钥交换见 §5.2 |
| ML-DSA-65 | `xray-crypto`（基于 `ml-dsa`） | 可选，经证书扩展携带 |

> TLS 1.3 由自研 `crates/xray-tls` 实现，不依赖 `rustls` 等外部 TLS 库。

## 8. 参考资料

- [XTLS/REALITY](https://github.com/XTLS/REALITY) - 官方实现
- [RFC 8446](https://tools.ietf.org/html/rfc8446) - TLS 1.3 规范
- [draft-ietf-tls-esni](https://datatracker.ietf.org/doc/draft-ietf-tls-esni/) - ECH 草案
- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) - ML-KEM 标准
