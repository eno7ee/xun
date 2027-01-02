# REALITY 协议实现细节补充

> 协议细节补充文档
> 行为对齐源码基线：xray-core v26.10.17（源码参考树 `xray-core-src/`）；互通二进制 pin：v26.11.9

本文档描述 REALITY 协议的关键实现细节（字节级布局、加密参数、传输线序），确保与 xray-core 完全兼容。

## 1. Session ID 加密详解

### 1.1 明文结构

```text
session_id 明文 (16 bytes):
┌─────┬─────┬─────┬─────┬─────────────┬─────────────────┐
│  0  │  1  │  2  │  3  │    4 - 7│     8 - 15      │
├─────┼─────┼─────┼─────┼─────────────┼─────────────────┤
│ V_x │ V_y │ V_z │ 0x00│Timestamp  │    ShortId      │
└─────┴─────┴─────┴─────┴─────────────┴─────────────────┘

字段说明:
- V_x: Xray 主版本号 (uint8)
- V_y: Xray 次版本号 (uint8)
- V_z: Xray 补丁版本号 (uint8)
- 0x00: 保留字段
- Timestamp: Unix 时间戳 (BigEndian uint32)
- ShortId: 客户端标识符 (可变长度 0-8 bytes)
  - 空字符串 "" 是合法值
  - 十六进制格式，长度为 2 的倍数
  - 最大长度 16 个十六进制字符 (即 8 字节)
  - 从位置 8 开始复制，不足 8 字节时右侧保持为 0
```

### 1.2 AES-GCM 加密参数

```text
加密算法: AES-256-GCM

参数:
┌──────────┬─────────────────────────────────────┐
│ Key      │ AuthKey (完整 32 bytes)             │
├──────────┼─────────────────────────────────────┤
│ Nonce    │ ClientHello.random[20:32] (12 bytes)│
├──────────┼─────────────────────────────────────┤
│ AAD      │ 构建时将 session_id 字段置零的 ClientHello │
│          │ （握手消息体，不含 TLS record 头）         │
├──────────┼─────────────────────────────────────┤
│ 明文     │ session_id[0:16] (16 bytes)         │
├──────────┼─────────────────────────────────────┤
│ 输出     │ 密文(16) + 认证标签(16) = 32 bytes  │
└──────────┴─────────────────────────────────────┘
```

### 1.3 客户端加密流程

```rust
// 伪代码
fn encrypt_session_id(
    auth_key: &[u8; 32],
    random: &[u8; 32],
    client_hello_raw: &[u8],
    version: (u8, u8, u8),
    timestamp: u32,
    short_id: &[u8],
) -> [u8; 32] {
    // 1. 构建明文
    let mut plaintext = [0u8; 16];
    plaintext[0] = version.0;  // V_x
    plaintext[1] = version.1;  // V_y
    plaintext[2] = version.2;  // V_z
    plaintext[3] = 0;          // reserved
    plaintext[4..8].copy_from_slice(&timestamp.to_be_bytes());
    plaintext[8..8+ short_id.len()].copy_from_slice(short_id);

    // 2. 准备加密参数
    let key = auth_key;                  // AES-256 密钥 (完整 32 bytes)
    let nonce = &random[20..32];         // 12 bytes nonce
    // AAD: 构建时将 session_id 字段置零的 ClientHello (握手消息体)
    let aad = client_hello_raw_with_zero_session_id;

    // 3. AES-GCM 加密
    let cipher = Aes256Gcm::new(key);
    let mut output = [0u8; 32];
    cipher.seal_in_place(nonce, aad, &plaintext, &mut output);

    output
}
```

### 1.4 服务端解密流程

```rust
// 伪代码
fn decrypt_session_id(
    auth_key: &[u8; 32],
    random: &[u8; 32],
    client_hello_raw_with_zero_session_id: &[u8],
    encrypted_session_id: &[u8; 32],
) -> Result<SessionIdData, Error> {
    // 1. 准备解密参数
    let key = auth_key;  // AES-256 密钥 (完整 32 bytes)
    let nonce = &random[20..32];
    // AAD: session_id 字段置零后的 ClientHello（握手消息体，不含 TLS record 头）
    let aad = client_hello_raw_with_zero_session_id;

    // 2. AES-GCM 解密
    let cipher = Aes256Gcm::new(key);
    let plaintext = cipher.open(nonce, aad, encrypted_session_id)?;

    // 3. 解析明文
    Ok(SessionIdData {
        version_x: plaintext[0],
        version_y: plaintext[1],
        version_z: plaintext[2],
        timestamp: u32::from_be_bytes(plaintext[4..8].try_into()?),
        short_id: plaintext[8..16].to_vec(),
    })
}
```

### 1.5 重要注意事项

1. **AAD 时序问题**: 加密时 AAD 必须是构建时将 session_id 字段置零的 ClientHello（握手消息体，不含 TLS record 头）
   ```text
   步骤:
   1. 将 session_id 字段全部置零 (32 字节 0x00)，写入 ClientHello.Raw[39:71]
   2. 使用完整 ClientHello.Raw (握手消息体) 作为 AAD 进行加密
   3. 将加密结果写回 ClientHello.Raw[39:71]
   ```

   服务端解密时同样使用 **session_id 字段置零后**的 ClientHello 握手消息体作为 AAD（先按偏移 39..71 置零，再整段作为 AAD；与客户端加密完全一致）。因此携带明文或密文 session_id 的 ClientHello 原始字节都不能通过校验，这正是防止 session_id 被移植到其他握手的绑定机制。

2. **session_id 在 ClientHello 中的位置**: 固定偏移 39 字节
   ```text
   ClientHello 结构:
   ├── HandshakeType (1 byte): 0x01
   ├── Length (3 bytes)
   ├── ProtocolVersion (2 bytes): 0x0303
   ├── Random (32 bytes)
   └── SessionIdLength (1 byte) + SessionId (32 bytes)← 偏移 39
   ```

## 2. 临时证书结构与签名

### 2.1 证书结构概览

REALITY 服务端生成的临时证书是一个特殊的 X.509 证书：

```text
临时证书结构:
┌─────────────────────────────────────────────────────────┐
│                    X.509 DER 编码                       │
├─────────────────────────────────────────────────────────┤
│ SerialNumber: 空(big.Int{})                            │
├─────────────────────────────────────────────────────────┤
│ PublicKey: Ed25519 公钥 (32 bytes)                      │
├─────────────────────────────────────────────────────────┤
│ Extensions (可选): ML-DSA-65签名                │
├─────────────────────────────────────────────────────────┤
│ Signature: HMAC-SHA512 输出 (64 bytes)← 覆盖原位置     │
└─────────────────────────────────────────────────────────┘
```

### 2.2 HMAC 签名计算

```rust
//伪代码
fn sign_certificate(
    auth_key: &[u8; 32],
    ed25519_public_key: &[u8; 32],
    cert: &mut [u8],
) {
    // 1. 计算 HMAC-SHA512
    let mut hmac = HmacSha512::new(auth_key);
    hmac.update(ed25519_public_key);
    let signature = hmac.finalize();  // 64 bytes

    // 2. 将签名写入证书末尾 64 字节
    let cert_len = cert.len();
    cert[cert_len - 64..].copy_from_slice(&signature);
}
```

### 2.3 ML-DSA-65 签名 (可选)

> 配置 `mldsa65Seed` 时证书含 ML-DSA-65 扩展；未配置时证书字节与不含该特性时一致。互通行为 NOT-RUN（当前树无 ML-DSA-65 e2e）。ML-DSA-65 原语为 RustCrypto `ml-dsa`（`crates/xray-crypto/src/mldsa.rs`）：seed keygen 与 circl `NewKeyFromSeed` 等价，签名取确定性模式（对应 circl `SignTo(randomized=false, ctx=nil)`）。证书扩展构造/解析在 `crates/xray-reality/src/cert.rs`，服务端签名在 `crates/xray-reality/src/server_handshake.rs`，客户端验证在 `crates/xray-reality/src/handshake.rs`。

当服务端配置了 `mldsa65Seed` 时，会添加后量子签名：

```text
ML-DSA-65 签名位置: cert.Extensions[0].Value
签名长度: 3309 bytes

证书扩展 DER 布局（互通陷阱）:
[3] EXPLICIT → Extensions SEQUENCE → Extension SEQUENCE → { OID 0.0, OCTET STRING(3309) }
Extension 条目自身的 SEQUENCE 不可省略：Go x509 解析器把 [3] 内容按
Extension SEQUENCE 列表遍历，缺层报 "x509: malformed extension"。

重要: HMAC 对象复用机制
─────────────────────────────────────────
xray-core 实现中，ML-DSA-65 签名使用的HMAC 对象与证书签名验证
是同一个对象（复用）。流程如下：

1. 创建 HMAC: h = HMAC-SHA512(AuthKey)
2. 写入公钥: h.Write(Ed25519PublicKey)
3. 验证证书签名: h.Sum(nil) == cert.Signature
4. 继续写入: h.Write(ClientHello.Raw)
5. 继续写入: h.Write(ServerHello.Raw)
6. ML-DSA-65 验证: Verify(h.Sum(nil), cert.Extensions[0].Value)

最终签名输入= HMAC-SHA512(AuthKey,Ed25519PublicKey || ClientHello.Raw || ServerHello.Raw)
```

```rust
// 伪代码 - 服务端签名
fn sign_certificate_mldsa65(
    auth_key: &[u8; 32],
    mldsa65_private_key: &Mldsa65PrivateKey,
    ed25519_public_key: &[u8; 32],
    client_hello_raw: &[u8],
    server_hello_raw: &[u8],
) -> Vec<u8> {
    // 注意: 复用与证书签名相同的 HMAC 对象
    let mut hmac = HmacSha512::new(auth_key);
    hmac.update(ed25519_public_key);      // 与证书签名相同
    hmac.update(client_hello_raw);        // 追加 ClientHello
    hmac.update(server_hello_raw);        // 追加 ServerHello
    let message = hmac.finalize();

    // ML-DSA-65 签名(context为 nil)
    mldsa65_private_key.sign(&message, None)
}

// 伪代码 - 客户端验证
fn verify_certificate_mldsa65(
    auth_key: &[u8; 32],
    mldsa65_public_key: &Mldsa65PublicKey,
    ed25519_public_key: &[u8; 32],
    client_hello_raw: &[u8],
    server_hello_raw: &[u8],
    signature: &[u8],
) -> bool {
    // 复用与证书签名验证相同的 HMAC 对象
    let mut hmac = HmacSha512::new(auth_key);
    hmac.update(ed25519_public_key);
    hmac.update(client_hello_raw);
    hmac.update(server_hello_raw);
    let message = hmac.finalize();

    // ML-DSA-65 验证 (context 为 nil)
    mldsa65_public_key.verify(&message, None, signature)
}
```

## 3. 服务端 ECDH 密钥处理

### 3.1 双密钥体系

REALITY 服务端使用两套独立的密钥：

```text
┌─────────────────────────────────────────────────────────┐
│                    密钥体系                │
├─────────────────────────────────────────────────────────┤
│  1. 认证密钥 (静态配置)                                  │
│     ├── 私钥: 服务端配置的 X25519 私钥                   │
│     ├── 公钥: 分发给客户端的公钥                         │
│     └── 用途: 派生 AuthKey，验证客户端身份               │
├─────────────────────────────────────────────────────────┤
│  2. TLS 握手密钥 (临时生成)                              │
│     ├── 每个连接生成新的 ECDH 密钥对│
│     └── 用途: TLS 1.3 标准密钥交换，提供前向保密         │
└─────────────────────────────────────────────────────────┘
```

### 3.2 AuthKey 派生流程

```rust
// 伪代码 - 服务端
fn derive_auth_key_server(
    server_private_key: &X25519StaticSecret,  // 配置的静态私钥
    client_key_share: &[u8],// 客户端 key_share
    client_random: &[u8; 32],
) -> [u8; 32] {
    // 1. 提取客户端公钥
    let client_public = extract_x25519_public(client_key_share);

    // 2. ECDH 计算共享密钥
    let shared_secret = server_private_key.diffie_hellman(&client_public);

    // 3. HKDF 派生 AuthKey
    let salt = &client_random[0..20];
    let mut auth_key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(salt), shared_secret.as_bytes())
        .expand(b"REALITY", &mut auth_key)
        .unwrap();

    auth_key
}
```

### 3.3 TLS 握手密钥生成

服务端为每个连接生成临时 X25519 密钥对，并按客户端提供的 key_share 选择组（实现见 `crates/xray-reality/src/server_handshake.rs`）：

- 客户端提供合法的 1216 字节 `0x11ec` share → 选择 X25519MLKEM768（与 Go/OpenSSL 目标在客户端提供该组时的默认偏好一致；客户端未提供时行为不变，仍选 X25519）；
- 否则 → 选择 X25519（`0x001d`），服务端临时钥与客户端 key_share 条目做 ECDH。

> **xray-core ≥ v26.10.17 的服务端强制要求**：上游 `xtls/reality` 模块（自 commit `83f6217` 起）仅当 ClientHello 存在 `X25519MLKEM768`（1216 字节）key share 时才进入 REALITY 认证，否则直接跳出认证、按 spider 回落处理（上游注释原文 "reject outdated/strange Client Hello that doesn't have X25519MLKEM768 before optional X25519"；服务端日志为 `authentication failed or validation criteria not met`）。因此 REALITY 客户端**必须**同时提供 `0x11ec` share 才能与该版本 xray-core 互通；认证公钥仍优先取 `0x001d` 条目；本地 uTLS Chrome 133 为两个 share 生成独立临时钥，Firefox 148 则显式复用。我方服务端保持宽松：两种 ClientHello 均接受。

REALITY 中认证公钥与 TLS 密钥交换对端钥是两个概念，服务端分别提取：

- **认证公钥**（AuthKey 侧）：客户端 REALITY 临时 X25519 公钥。提取规则：优先取纯 X25519（`0x001d`，32 字节）条目；仅当客户端只提供混合 share 时才取其末 32 字节。xray-core/uTLS 客户端即使同时提供混合 share，认证钥也在 `0x001d` 条目——混合 share 由 TLS 栈填充自己的临时钥，与 REALITY 认证无关。
- **TLS 对端钥**：服务端所选组条目内的 X25519 分量。选 `0x001d` 时即上述认证公钥；选 `0x11ec` 时是混合 share 末 32 字节（Chrome 指纹与认证公钥不同；Firefox 指纹复用认证公钥）。

## 4. X25519MLKEM768 混合密钥交换

> 互通行为由 `crates/xray-reality/tests/xray_rs_client_test.rs` 的 rs→core 握手覆盖；独立 ML-KEM 互通入口 NOT-RUN。实现位置：ML-KEM-768 原语 `crates/xray-crypto/src/mlkem.rs`（RustCrypto `ml-kem`）；share 布局与组合 `crates/xray-tls/src/hybrid.rs`；客户端 `crates/xray-reality/src/client.rs`；服务端 `crates/xray-reality/src/server_handshake.rs`。
>
> **我方客户端口径**：无论 `postQuantum` 配置为何，ClientHello 一律同时提供 `0x001d` + `0x11ec` 两个 share（Chrome 使用独立 X25519 临时钥，Firefox 复用），以满足 xray-core ≥ v26.10.17 的强制要求；对端仍可选纯 X25519。`postQuantum` 配置项保留但无行为差异（仅配置兼容）。
>
> **共享密钥组合是明文拼接，无额外 HKDF-Extract**：`ss_mlkem(32) || ss_x25519(32)` 共 64 字节直接作为 TLS 1.3 密钥调度的 IKM（fork 注释引 draft-ietf-tls-ecdhe-mlkem §3.1.3；该组的共享密钥长度为 64 字节，非经典组的 32 字节）。
>
> xray-core 客户端（go1.26.1 构建）的 uTLS chrome 指纹 ClientHello 约 1760 字节，已包含 ML-KEM share——因此 xray-core 客户端 → 我方服务端方向同样能完成真实的混合协商，并非只有我方客户端单向。

### 4.1 KeyShare 结构

```text
客户端 KeyShare (1216 bytes):
┌─────────────────────────────────────────┐
│ ML-KEM-768 封装密钥 (1184 bytes)        │
├─────────────────────────────────────────┤
│ X25519 公钥 (32 bytes)                  │
└─────────────────────────────────────────┘

服务端 KeyShare (1120 bytes):
┌─────────────────────────────────────────┐
│ ML-KEM-768 密文 (1088 bytes)            │
├─────────────────────────────────────────┤
│ X25519 公钥 (32 bytes)                  │
└─────────────────────────────────────────┘
```

### 4.2 服务端处理流程

```rust
// 伪代码（对应 `crates/xray-reality/src/server_handshake.rs`）
fn handle_x25519mlkem768(
    client_key_share: &[u8],  // 1216 bytes
) -> (Vec<u8>, Vec<u8>) {     // (server_key_share, shared_secret)
    const MLKEM_ENCAP_KEY_SIZE: usize = 1184;
    const MLKEM_CIPHERTEXT_SIZE: usize = 1088;

    // 1. 分离客户端密钥
    let mlkem_encap_key = &client_key_share[..MLKEM_ENCAP_KEY_SIZE];
    let x25519_public = &client_key_share[MLKEM_ENCAP_KEY_SIZE..];

    // 2. X25519 密钥交换
    let x25519_ephemeral = X25519EphemeralSecret::random();
    let x25519_public_server = X25519PublicKey::from(&x25519_ephemeral);
    let x25519_shared = x25519_ephemeral.diffie_hellman(
        &X25519PublicKey::from(x25519_public)
    );

    // 3. ML-KEM-768 封装
    let mlkem_key = MlKem768EncapsulationKey::from(mlkem_encap_key);
    let (mlkem_shared, mlkem_ciphertext) = mlkem_key.encapsulate();

    // 4. 组合共享密钥: 明文拼接 ML-KEM || X25519，共 64 字节，
    //    无额外 HKDF-Extract（draft-ietf-tls-ecdhe-mlkem §3.1.3）
    let mut shared_secret = Vec::with_capacity(64);
    shared_secret.extend_from_slice(&mlkem_shared);   // 32 bytes
    shared_secret.extend_from_slice(&x25519_shared);  // 32 bytes

    // 5. 组合服务端 KeyShare:密文 || X25519公钥
    let mut server_key_share = Vec::with_capacity(1120);
    server_key_share.extend_from_slice(&mlkem_ciphertext);      // 1088 bytes
    server_key_share.extend_from_slice(&x25519_public_server);  // 32 bytes

    (server_key_share, shared_secret)
}
```

### 4.3 客户端处理流程

```rust
// 伪代码（对应 `crates/xray-reality/src/client.rs`）
fn client_x25519mlkem768(
    mlkem_decap_key: &MlKem768DecapsulationKey,
    x25519_secret: &X25519EphemeralSecret,
    server_key_share: &[u8],  // 1120 bytes
) -> Vec<u8> {
    const MLKEM_CIPHERTEXT_SIZE: usize = 1088;

    // 1. 分离服务端响应
    let mlkem_ciphertext = &server_key_share[..MLKEM_CIPHERTEXT_SIZE];
    let x25519_public = &server_key_share[MLKEM_CIPHERTEXT_SIZE..];

    // 2. ML-KEM-768 解封装
    let mlkem_shared = mlkem_decap_key.decapsulate(mlkem_ciphertext);

    // 3. X25519 密钥交换
    let x25519_shared = x25519_secret.diffie_hellman(
        &X25519PublicKey::from(x25519_public)
    );

    // 4. 组合共享密钥
    let mut shared_secret = Vec::with_capacity(64);
    shared_secret.extend_from_slice(&mlkem_shared);
    shared_secret.extend_from_slice(&x25519_shared);

    shared_secret
}
```

## 5. 真实证书路径（Spider）行为

### 5.1 xray-core 行为

`UClient` 握手完成但证书校验失败（`!uConn.Verified`，reality.go v26.10.17）时，core 并非只报错：

1. 记日志 `REALITY: received real certificate (potential MITM or redirection)`；
2. 启动 HTTP/2 爬取协程：在**同一条 TLS 连接**上向 `https://<ServerName><spiderX>` 发起 GET，解析响应中的 `<a href>` 链接，再按 `spiderY` 参数以随机并发、随机请求数、`padding` Cookie 与随机间隔继续访问，模拟浏览器节奏（连接保持打开，源码注释 "Do not close the connection"）；
3. 主路径随机延迟（`RandBetween(spiderY[8], spiderY[9])` 毫秒）后返回 `REALITY: processed invalid connection`。

| 场景 | 客户端行为 |
|------|----------|
| 回落目标为自签名证书 | WebPKI 校验即失败：`common/retry: [x509: certificate signed by unknown authority]`，5 次拨号后放弃 |
| 回落目标为真实站点（有效 WebPKI 证书） | 每次 attempt：日志 `REALITY: received real certificate ...` → 爬取协程在连接上运行 → 主路径报 `REALITY: processed invalid connection`；出站层通用重试共 5 次，最终 `failed to find an available destination` |

即真实证书路径的处理是**报错 + 通用重试 + 后台爬取**：core 会经回落中继向目标站点发出真实 HTTP/2 请求，`spiderX`/`spiderY` 是驱动该爬取的活跃配置字段，不是兼容死字段。服务端回落本身是透明中继，爬取由探测方客户端的 `UClient` 在被中继的连接上发起。

> v26.10.17 新增一条进入回落路径的触发条件：ClientHello 无 `X25519MLKEM768` share 时服务端直接按无效连接处理（见 §3.3），客户端侧观测与上述一致（收到目标站真实证书 → 判定 Spider）。该版本服务端对此的日志为 `REALITY: processed invalid connection from ...: authentication failed or validation criteria not met`（解析失败的 Hello 仍为 `failed to read client hello`）。

### 5.2 XUN 对齐行为

客户端证书校验失败一律断连（单次尝试，不重试），且有意跳过 core 的 Spider 爬取步骤——不向目标站点发起任何请求、直接关闭连接；这与 xray-core 的差异（core 报错 + 通用重试 + 后台爬取）是登记的行为差异。出口按证书形态区分：结构不似临时证书（解析失败）产出 `HandshakeResult::RealCertificate`，形似但 HMAC 尾或 CertificateVerify 无效经 `CertificateVerificationFailed` 报错断连。其余次要差异：xray-core 有通用重试 ×5、回落路径做 WebPKI 校验、SOCKS5 先回成功应答后失败；XUN 均为单次/直接失败。

## 6. TLS 握手消息序列

### 6.1 完整握手流程

```text
ClientServer
   ││
   │  ClientHello                                      │
   │  ├── legacy_version: 0x0303                       │
   │  ├── random: 32 bytes                             │
   │  ├── session_id: 32 bytes (加密认证数据)          │
   │  ├── cipher_suites                                │
   │  └── extensions:                                  │
   │      ├── server_name: 目标网站                    │
   │      ├── supported_versions: [TLS 1.3]            │
   │      ├── key_share: X25519/MLKEM                  │
   │      └── ...                                      │
   │──────────────────────────────────────────────────>│
   │                    [服务端验证 session_id]        │
   │[派生 AuthKey]                 │
   │                    [生成临时 ECDH 密钥]           │
   │                                      ServerHello  │
   │  ├── legacy_version: 0x0303                       │
   │  ├── random: 32 bytes                             │
   │  ├── session_id: 回显客户端值                     │
   │  ├── cipher_suite: 选定套件                       │
   │  └── extensions:                                  │
   │      ├── supported_versions: TLS 1.3              │
   │      └── key_share: 服务端临时公钥                │
   │<──────────────────────────────────────────────────│
   │                                                   │
   │  [ChangeCipherSpec] (兼容性)                      │
   │<──────────────────────────────────────────────────│
   │                                                   │
   │  {EncryptedExtensions}                            │
   │<──────────────────────────────────────────────────│
   │                                                   │
   │  {Certificate} (临时证书)                         │
   │<──────────────────────────────────────────────────│
   │                                                   │
   │  {CertificateVerify}                              │
   │<──────────────────────────────────────────────────│
   │                                                   │
   │  {Finished}                                       │
   │<──────────────────────────────────────────────────│
   │                                                   │
   │  [客户端验证证书]                                 │
   │  [Application Data]                               │
   │<─────────────────────────────────────────────────>│
```

### 6.2 ClientHello 字节布局

```text
偏移    长度    字段
────────────────────────────────────
0       1       HandshakeType (0x01 = ClientHello)
1       3       Length
4       2       ProtocolVersion (0x0303)
6       32      Random
38      1       SessionIdLength (0x20 = 32)
39      32      SessionId (加密的认证数据)
71      2       CipherSuitesLength
73      N       CipherSuites
73+N    1       CompressionMethodsLength
74+N    1       CompressionMethods (0x00)
75+N    2       ExtensionsLength
77+N    M       Extensions
```

### 6.3 关键扩展格式

```text
KeyShare 扩展 (X25519):
┌────────────────────────────────────┐
│ ExtensionType: 0x0033 (2 bytes)    │
│ Length: 36 (2 bytes)               │
│ ClientKeyShareLength: 34 (2 bytes) │
│ Group: 0x001D (X25519) (2 bytes)   │
│ KeyLength: 32 (2 bytes)            │
│ KeyData: 32 bytes                  │
└────────────────────────────────────┘

KeyShare 扩展 (X25519MLKEM768):
┌────────────────────────────────────┐
│ ExtensionType: 0x0033 (2 bytes)    │
│ Length: 1222 (2 bytes)             │
│ ClientKeyShareLength: 1220│
│ Group: 0x11ec (X25519MLKEM768)    │
│ KeyLength: 1216 (2 bytes)          │
│ KeyData: 1216 bytes                │
│   ├── ML-KEM-768 EncapKey: 1184    │
│   └── X25519 Public: 32            │
└────────────────────────────────────┘
```

## 7. VLESS UDP 关联与数据报分帧

> 依据：`crates/xray-vless/tests/golden_vectors.rs::golden_udp_datagrams`（pinned core 采集的 command=2 头与两条长度前缀数据报）；本地端到端往返见 `crates/xray-bin/tests/udp_datagram.rs`。实现见 `crates/xray-vless/src/udp.rs`。

### 7.1 关联建立

- 客户端在 VLESS 请求头中使用 `command = 2`（UDP）。目的地址/端口写在请求头内，整个关联期间固定，不存在逐包地址。
- 服务端在解析请求头后立即回 2 字节 VLESS 响应头（版本 + addon），随后进入数据报中继；客户端上行不等响应即可发送（与 TCP 路径的并发模式一致）。

### 7.2 数据报分帧

关联建立后，双向的每个 UDP 数据报按以下格式承载在流上：

```text
┌──────────────────────┬──────────────────┐
│ Length (2 bytes, BE) │ Payload (Length) │
└──────────────────────┴──────────────────┘
```

- `Length` 为 2 字节大端无符号整数，即紧随其后的 payload 字节数，上限 65535。
- 帧与帧之间无填充、无间隔；多个帧可与一个 TLS 记录内的数据流式交错到达，需按长度前缀增量切分。
- 不含地址字段、不含 FRAG：分片重组是 SOCKS5 层的职责，本代理在 SOCKS UDP 入站处丢弃 `FRAG != 0` 的数据报。

### 7.3 实现口径与边界

- 零长度帧在格式上合法；XUN 中继侧不转发空数据报（无意义负载）。xray-core 对零长度帧的行为未验证。
- XUN 服务端对 UDP 关联按 freedom 出站直连目的；XUN SOCKS5 入站的 UDP ASSOCIATE 按目的地址维护会话表（闲置 300s 淘汰），每个目的在配置了 VLESS+REALITY 出站时建立独立 UDP 关联，否则 freedom 直连。

## 8. mux.cool 多路复用帧格式

> 依据：xray-core 多路复用实现源码（本地 `xray-core-src` 的 `common/mux/`：`frame.go`/`writer.go`/`reader.go`/`client.go`/`server.go`/`session.go`）；§8.4 字节级样例与包内 `mux_test.go` 断言一致（复现命令 `go test ./common/mux/`）；双向链路级互通行为由测试 `crates/xray-bin/tests/mux_interop.rs` 钉住。

### 8.1 在 VLESS 中的承载

- 客户端在 VLESS 请求头中使用 `command = 0x03`（`RequestCommandMux`）。与 TCP/UDP 命令不同，**该命令的请求头不携带目的地址/端口**：编码端跳过地址与端口字段，解码端直接重造目的 `v1.mux.cool`（端口不参与匹配）。现有 XUN `xray-vless::protocol` 对命令后的端口/地址无条件解析/写出，mux 分支必须跳过（对齐 `proxy/vless/encoding/encoding.go` 的两侧行为）。
- VLESS 响应头照常发送（版本 + addon 长度）；mux 帧流从响应头之后开始。客户端不等待响应头即可开始发送 mux 帧（首帧发出时机见 §8.3，与 §7.1 注明的并发口径一致）。
- 服务端入口：入站处理器将连接交给包装了内部分发器的 mux 服务端，仅当目的地址为 `v1.mux.cool` 时进入解复用，否则按普通目的转发（`common/mux/server.go` 的 `Dispatch`/`DispatchLink`）。
- 复用客户端侧的目的写死为 `v1.mux.cool:9527`（`muxCoolAddress`/`muxCoolPort`）；由于请求头不含地址/端口，9527 永不上线。

### 8.2 帧结构与常量

每帧由元数据块与可选载荷块组成：

```text
┌────────────────────┬──────────────────────────────────────────────┐
│ MetaLen (2B, BE)   │ 元数据（MetaLen 字节，不含载荷块）           │
├────────────────────┤ 载荷块（仅 option 携带 0x01 时存在）          │
│                    │ ├── ChunkLen (2B, BE) ──┬───────────────────┤
│                    │ └── Payload (ChunkLen)  │                   │
└────────────────────┴─────────────────────────┴───────────────────┘

元数据：
┌──────────────────┬────────────────┬──────────┬──────────┬─────────────┐
│ SessionID (2B BE)│ Status (1B)    │ Option(1B)│ [Target] │ [扩展字段]  │
└──────────────────┴────────────────┴──────────┴──────────┴─────────────┘

Target（仅 New 帧，或满足 §8.2 解析规则的 Keep 帧）：
┌───────────────┬────────────┬──────────────────────────────────────┐
│ Network (1B)  │ Port (2B BE)│ Address（同 VLESS 地址格式，见下）  │
└───────────────┴────────────┴──────────────────────────────────────┘
```

常量（`common/mux/frame.go`）：

- `Status`：`0x01` New（新会话首帧）、`0x02` Keep（后续帧；服务端→客户端所有帧）、`0x03` End（关闭会话）、`0x04` KeepAlive（保留，见 §8.3）。
- `Option`：`0x01` 携带载荷块，`0x02` 错误标记（仅与 End 组合，表示上游读失败）。
- `Network`：`0x01` TCP、`0x02` UDP。
- `Address`：1 字节类型 + 地址体，`0x01` IPv4（4 B）、`0x02` 域名（1 B 长度 + 域名）、`0x03` IPv6（16 B），端口在地址之前。
- 接收端约束：`MetaLen > 512` 即报错并**断开整条隧道**；New 帧必须携带 Target。
- Keep 帧默认无 Target；仅当元数据长度 > 4 且第 5 字节恰为 `0x02` 时按 UDP Target 解析（该情形仅出现在 UDP over mux，TCP 流复用中 Keep 帧元数据恒为 4 字节，无歧义）。
- 流（TCP）类型的载荷分块：写端每帧载荷 ≤ 8192 字节；`ChunkLen` 为 2 字节 BE（理论上限 65535），读端按长度前缀增量切分。载荷块格式与 §7.2 的 UDP 分帧完全同构。

### 8.3 方向语义与会话管理

- **客户端→服务端**：每个会话首帧为 New（带 Target），后续数据帧为 Keep；会话结束发 End。首帧发出时机：本地首包就绪则随 New 携带（option 0x01），100 ms 内无首包则发**不带 option 的纯元数据 New**（先声明会话再等数据）。
- **服务端→客户端**：所有数据帧一律为 Keep（**首帧也是 Keep，无 New**）；会话结束发 End；上游读错误时 End 置 option `0x02`。服务端不主动开新会话；客户端收到意外 New 帧时丢弃其载荷并忽略。
- **SessionID**：客户端分配，从 1 起单调递增（u16）；服务端按客户端给的 ID 建表，不检测重复（ID 唯一性是客户端义务）。
- **未知会话**：Keep 指向不存在的会话时，收端回 End（通知对端关闭）并丢弃载荷；双向对称。End 指向不存在会话时静默忽略。
- **载荷处理纪律**：End/KeepAlive 及服务端方向 New 均可能携带载荷块，收端必须按 option `0x01` 决定是否读取并丢弃，否则帧流失步。
- **KeepAlive**（`0x04`）：双向按「带 option 0x01 则读丢弃」处理；上游没有任何发送方，属保留值，rs 不主动发送但必须容忍。
- **未知 Status**：服务端与客户端均直接报错断链。
- **空闲关闭**：双方各有一个监测循环：客户端每 16 s、服务端每 60 s 检查一次，若「无活跃会话且期间无新会话分配」则关闭整条隧道。无专门的隧道级关闭帧，隧道生命周期随底层连接终止而结束。

### 8.4 字节级样例（参考实现执行产出）

| 场景 | 字节（hex） | 解读 |
|------|------------|------|
| New+载荷（客户端首帧） | `0014 0001 01 01 01 0050 02 0b 6578616d706c652e636f6d 0004 61626364` | MetaLen=20；sid=1；New；option=data；TCP；端口 80；域名 example.com；载荷块 len=4 "abcd"（合计 28 B） |
| New 纯元数据 | `000c 0002 01 00 01 01bb 01 7f000001` | MetaLen=12；sid=2；New；无 option（无载荷块）；TCP；443；IPv4 127.0.0.1（IPv4 地址无长度前缀，对照 §8.2 与 `mux.rs` 金标） |
| Keep+载荷 | `0004 0001 02 01 0004 65666768` | MetaLen=4（无 Target）；Keep；data；"efgh" |
| End | `0004 0001 03 00` | MetaLen=4；End；无 option |
| End+错误 | `0004 0002 03 02` | End；option=0x02（上游读失败） |
| KeepAlive | `0004 0009 04 00` | 合成样例；上游无发送方 |
| 服务端响应数据 | `0004 0001 02 01 0005 68656c6c6f` | 服务端→客户端首帧亦为 Keep；"hello" |
| 流载荷边界 | `0016 0004 01 01 01 1f90 02 0d 73706c69742e6578616d706c65 2000 <8192 B>` | 单帧载荷 0x2000=8192 B（流类型写端分块上限的实证） |

### 8.5 UDP over mux 与 XUDP（666 形态）

> 依据本地源码树 xray-core（`proxy/vless/outbound/outbound.go`、`common/xudp`、`common/mux/server.go`、`proxy/vless/inbound/inbound.go`；行为对齐基线见本文头部）。

- **666 形态改写**：Vision 流控账户（`xtls-rprx-vision`）下的 VLESS UDP 请求被客户端改写为 `command = 0x03` + 目的 `v1.mux.cool:666`（端口不上 wire，同 §8.1 的 mux 请求头规则），连接内承载独立的 XUDP 帧流：SessionID 恒 0；首帧为 New + option `0x01` + Network UDP target，元数据尾部追加 8 字节 GlobalID；后续上行帧为 Keep + option `0x01`，携带 per-packet Target（满锥逐包寻址）。出站 flow 后缀 `xtls-rprx-vision-udp443` 表示放行 UDP/443 并截断为 `xtls-rprx-vision`（仅出站接受；入站不收该值）。
- **GlobalID**：8 字节关联标识，客户端对同一（源，目的）二元组保持稳定；服务端不校验其与地址的关系，只用作会话复用键。全 0（或缺席）MUST 按普通 UDP 会话处理。wire 上无独立标志位，提取启发式：New、option `0x01`、Network UDP 与元数据尾部 ≥8 字节同时满足时，末 8 字节即 GlobalID（`frame.go:216-219`；`isMuxAndNotXUDP` 判别特征为 SessionID 为 0 且首个 target 字节为 UDP）。
- **服务端会话语义（XUDPManager）**：非空 GlobalID 命中注册表时，复用既有上游 UDP link，旧 mux 会话先收 End 再移交（旧端收尾不再回包）。未命中时先占位 Initializing（并发 New 丢包回 End、不断链），再 dispatch（失败删占位并断整条隧道）；激活后进入 Active。会话关闭进入 Expiring，上游保留 60 s 供复用，分钟级全局回收。Vision 账户隧道的 allowedNetwork 为 UDP：TCP-target New 断整条（`server.go:189-193`）。9527 复用形态（常规 mux 会话 Target=UDP 的 New）走同一套服务端语义。
- **尺寸水印**：上行 >7526 B 静默丢弃（`xudp.go:100`）；下行按 8 KiB 缓冲读取，超长数据报被截断（对齐 core 固定缓冲口径）。
- **Full-cone 回路**：下行 Keep 帧以数据报来源为 per-packet Target；固定目的上游无来源信息时以会话目标替代。

### 8.6 XUN 实现口径

- 帧编解码放 `xray-vless`（与既有 codec 同层），解析保持有界纪律：`MetaLen ≤ 512`、域名长度字段有界、载荷块按 `ChunkLen` 有界读取，拒绝越界即断链。
- 服务端解复用入口替换 `xray-proxy/handler/vless.rs` 中 `Command::Mux => bail!` 分支：VLESS 响应头照发，随后进入 mux 帧循环。
- 客户端复用管理器需实现：会话 ID 分配（从 1 递增）、首帧 100 ms 口径、未知会话回 End、空闲监测（可取 16 s 口径）；背压与隧道重建属于实现语义，不在本节。
- 范围：TCP 流复用先行；UDP over mux 见 §8.5，反向复用不实现（§8.7）。

### 8.7 范围外记录（rs 不实现，备查）

- **反向复用（v1.rvs.cool）**：New 帧元数据在 Target 之后可携带来源与本地地址（供服务端还原真实来源）；仅在 reverse proxy 功能中出现，rs 不实现。

## 9. WebSocket 与 HTTPUpgrade 传输语义

> 依据 xray-core（`xray-core-src/transport/internet/websocket/`、`transport/internet/httpupgrade/`）。两侧均 `security=none` 场景；REALITY 与二者不可叠加（xray-core 约束 `security=reality` 要求 `network=tcp`）。

### 9.1 WebSocket 握手

- 客户端请求为标准 RFC 6455 升级：`GET <path> HTTP/1.1` + `Host` + `Upgrade: websocket` + `Connection: Upgrade` + `Sec-WebSocket-Key` + `Sec-WebSocket-Version: 13`。Host 取 `wsSettings.host`（空则回落拨号地址，无 TLS 层时无 serverName 概念）；path 经 `GetNormalizedPath` 规范化（空 → `/`，补前导 `/`）。
- `?ed=<n>` 查询参数声明早数据窗口，xray 在 `WebSocketConfig.Build` 中将其从 wire path 剥除；服务端比较的是剥除后的精确 path——客户端不剥 `?ed=` 会被服务端 404。
- 早数据经 `Sec-WebSocket-Protocol` 头携带（Go `base64.RawURLEncoding`，即 base64url 无 padding）。服务端解码不受自身 ed 配置门控：头存在且可解码即接受，并在 101 响应中回显该头（`hub.go`）。
- 服务端校验：path 精确匹配、host 配置时校验（`IsValidHTTPHost` 语义）。任一失败回裸 `HTTP/1.1 404 Not Found`（`Connection: close` + `Content-Length: 0`）后关连接，无其他响应体。
- 服务端 101 响应：`Sec-WebSocket-Accept`（标准 SHA-1/base64 派生）+ 接受早数据时回显 `Sec-WebSocket-Protocol`。101 之后为 RFC 6455 帧流；客户端在收到 101 前管线发送的字节由服务端在握手后直接送入帧解析。

### 9.2 WebSocket 帧

- 客户端 → 服务端帧必须 masked，反向不 masked；读端按自身角色决定期望掩码。
- ping 须尽快回 pong（xray 在读循环内回写，不依赖应用层写路径）；close 语义遵循 RFC 6455。

### 9.3 HTTPUpgrade

- 伪升级：无 `Sec-WebSocket-Key`/`Sec-WebSocket-Accept`。请求为 `GET <path> HTTP/1.1` + `Host` + `Upgrade: websocket` + `Connection: Upgrade`（+ 自定义头）。
- 服务端校验：host（配置时，`IsValidHTTPHost`）、path 精确匹配、`Upgrade`/`Connection` 两头部与期望值**精确小写相等**（非 token 列表解析）。任一失败**不回任何响应直接关连接**（`hub.go`）。
- 服务端响应恰好为 `HTTP/1.1 101 Switching Protocols` + `Connection: Upgrade` + `Upgrade: websocket` 三行；客户端校验 101 与两头（大小写不敏感）。101 之后为裸字节流，无帧化。
- `?ed=` 在此传输不携带握手数据：xray 仅用它延迟读 101；XUN 总是立即校验，两种时序可互通。

### 9.4 配置兼容性口径（XUN）

- `wsSettings.heartbeatPeriod`（客户端心跳秒数）与 `acceptProxyProtocol`（PROXY protocol v2）：rs 解析但未驱动，配置兼容不影响互通。
- plain VLESS 不发送 ws 早数据（VLESS 请求头作为首帧载荷发送；xray 服务端对两种时序均接受）。

## 10. XHTTP（splithttp）传输语义

> 依据本地源码树 xray-core（`xray-core-src/transport/internet/splithttp/`、`common/utils/browser.go`；行为对齐基线见本文头部）。覆盖 h1/h2；h3/QUIC 路径不在对齐范围（rs 非目标）。范围裁剪：xmux、placement 变体、obfs padding 等不做。

### 10.1 请求 URL 与元数据布局

- 请求 URL：`{https|http}://{host}/{path}/{session}/{seq}?{query}`。有 tls 或 reality 时 scheme 为 `https`，否则 `http`（`dialer.go:305-309`）。host 填充顺序：`xhttpSettings.host` → tls/reality `serverName` → 拨号地址（`dialer.go:310-319`）。
- path 归一化（`config.go:20-36`）：空或无前导 `/` 补前导 `/`；无尾随 `/` 补尾随 `/`。path 中 `?` 后部分为固定 query（`config.go:38-54`），拼入每个请求 URL。
- session：每代理连接一个随机 UUIDv4 字符串（`dialer.go:343-346`）；stream-one 模式恒无 session。seq：仅 packet-up 使用，从 `0` 起十进制递增（`dialer.go:503-504`）。
- placement 缺省：session=path、seq=path、uplinkData=body（`config.go:215-234`）；path 追加顺序 session 后 seq（`appendToPath`，`config.go:529-533`）。非 path placement 的缺省 key：header=`X-Session`/`X-Seq`，query/cookie=`x_session`/`x_seq`（`config.go:236-262`）。rs 首版仅实现 path/path/body（设计文档 §4）。
- 服务端提取（`config.go:383-428`）：按 placement 从 path 前缀之后逐段取（先 session 后 seq）、query key、header 或 cookie。

### 10.2 模式与 HTTP 版本裁决

- mode 裁决（`dialer.go:332-341`，客户端侧）：显式 `packet-up`/`stream-up`/`stream-one` 照用；`""` 或 `auto` → 有 REALITY 时（有 `downloadSettings` → `stream-up`，否则 `stream-one`），无 REALITY → `packet-up`。
- HTTP 版本（`dialer.go:82-96`，客户端侧）：REALITY → 恒 `h2`；无 TLS → `h1.1`；ALPN 恰为单值 `http/1.1` → `h1.1`；单值 `h3` → h3（rs 报错不支持）；其余（含多值 ALPN）→ `h2`。
- 服务端监听：TLS/REALITY 解封后，同一 listener 同时接受明文 HTTP/1.1 与 h2c（按前导字节自动识别，`hub.go:556-565`）；`ReadHeaderTimeout` 4s；`MaxHeaderBytes` 缺省 8192（`config.go:207-213`）。

### 10.3 缺省请求头伪装（browser/fetch）

- 客户端每个请求的头基线为 `config.headers`（配置自定义头），再叠加缺省伪装（`utils.TryDefaultHeadersWith(header, "fetch")`，`config.go:56-63`）：未配置 UA 时按 chrome+fetch 注入——`User-Agent`（Chrome/<CPU 种子随机版本>）、`Sec-CH-UA`（GREASE 品牌列表）、`Sec-CH-UA-Mobile: ?0`、`Sec-CH-UA-Platform: "Windows"`、`DNT: 1`、`Accept-Language: en-US,en;q=0.9`、`Accept: */*`、`Accept-Language`、`Cache-Control: no-cache`、`Pragma: no-cache`、`Priority: u=1, i`、`Sec-Fetch-Mode: cors`、`Sec-Fetch-Dest: empty`、`Sec-Fetch-Site: same-origin`（`browser.go:240-263`）。
- Chrome 版本由 CPU 信息播种的 PRNG 依发布节奏推算（`browser.go:25-32`），逐实例动态；rs 采固定一致的 chrome/fetch 头集（与 xray-core 的行为差异；服务端从不校验这些头，不影响互通）。
- stream-up/stream-one 请求另有 `Content-Type: application/grpc`（伪装；未配 `noGRPCHeader` 时，`config.go:326-328`）。

### 10.4 xPadding

- 缺省参数：长度范围 `{100, 1000}`（`xpadding.go:179-188`）；method 缺省 `repeat-x`（生成 `'X'` 重复；`xpadding.go:143-145`）；请求侧 placement 缺省 query-in-header：key=`x_padding`，宿主头 `Referer`（`config.go:314-321`、`364-371`）；响应侧缺省 placement 为 header，头名 `X-Padding`（`hub.go:120-125`）。
- 请求侧 query-in-header 写法：把**请求 URL 的 query 整体替换**为 `x_padding=<padding>` 后的 URL 字符串写入 `Referer` 头；请求 URL 本身不含 padding（`xpadding.go:200-207`）。服务端提取顺序：`Referer` 头的 query 中的 `x_padding` → 无 Referer 时请求 URL query 的 `x_padding`（`xpadding.go:256-268`）。
- padding 应用于**每个**请求（packet-up 每个 POST、stream-up/one 的上行请求、GET 下行）与**每个**响应（`hub.go:110-127`）。
- 服务端校验（`hub.go:142-149` → `xpadding.go:307-333`）：空 padding → **400**（v26.10.17 起 padding 强制）；`repeat-x`/缺省按字节长度 ∈ [from, to]；`tokenish` 按 HPACK Huffman 编码长度 ∈ [from-2, to+2]。rs 首版仅 `repeat-x`。
- 响应侧 padding 写在响应头（缺省 `X-Padding`）；stream-up 心跳帧（见 10.6）不参与 padding 校验。

### 10.5 客户端数据面（三模式）

- **stream-down**（所有分体模式共用）：单条 GET，session 入 path（无 seq），padding 照发；响应状态须 200，body 即下行流（`client.go:47-99`）。h1 传输下 `DisableKeepAlives: true`（`dialer.go:272`）使该 GET 在线上携带 `Connection: close`——body 结束即连接结束；Go 服务端下行响应无 Content-Length，由 net/http 流式（chunked）写出（`hub.go:356-375`）。
- **packet-up**：上行经有界批量管道（单请求上限 `scMaxEachPostBytes.rand()`，缺省 `{1000000,1000000}`，`config.go:140-149`；`dialer.go:453-470`）逐块 POST：session 入 path、seq 递增、body 整包、`Content-Length` 精确；POST 间按 `scMinPostsIntervalMs.rand()`（缺省 30ms）限速（`dialer.go:506-510`）。h1 下请求整包序列化写入原始 socket 连接池，响应惰性读取（先记数后排水，写失败换池内连接重试，`client.go:122-176`）；h2 下每 POST 独立请求，`client.Do` 出错即置 `closed` 拆链、不重发（`client.go:109-116`）。
- **stream-up**：单条流式 POST（方法为 `uplinkHTTPMethod`，缺省 POST），session 入 path、无 seq，body 持续写；响应 body 丢弃、状态须 200（`client.go:60-99`）。
- **stream-one**：单条 POST（body 为本地管道），**无 session**；请求 body 即上行、响应 body 即下行，要求 h2 全双工（`dialer.go:423-432`、`client.go:60-99`）。
- **downloadSettings**：仅客户端消费的独立 streamSettings（自有 dest/host/tls/reality/xhttp 配置），下行 GET 改走它拨号（`dialer.go:353-396`）；仅 packet-up/stream-up 可配（auto 裁决已体现，与 stream-one 互斥）。下行连接的请求 authority 取 config host → TLS serverName → REALITY serverName → 拨号地址（`dialer.go:375-385`）；HTTP 版本按该连接自己的 security/ALPN 裁决（REALITY 恒 h2，TLS 空 ALPN 亦为 h2，详见 §11.4）。

### 10.6 服务端数据面（hub）

- 请求处理顺序（`hub.go:96-195`）：host 白名单（配置时，校验失败 404）→ path 前缀匹配（失败 404）→ 写 CORS 头（`Access-Control-Allow-Origin`：无 Origin 为 `*`，有则回显；cookie placement 加 `Access-Control-Allow-Credentials: true`，`config.go:99-130`）→ `OPTIONS` 预检回 200 → padding 提取校验（失败 400）→ 提取 session/seq。
- 方法分派（`hub.go:188-403`）：
  - GET 无 seq：**下行**。响应头 `X-Accel-Buffering: no`、`Cache-Control: no-store`、（未配 `noSSEHeader`）`Content-Type: text/event-stream`，立即 Flush；其后连接载体为 splitConn（packet-up/stream-up 读端为该 session 的 uploadQueue，stream-one 读端为请求 body）。GET 到达即视为会话齐活（30s 未齐活回收，`hub.go:79-91`），连接结束即删会话（`hub.go:349-355`）。
  - POST 带 seq：**packet-up 上行**。body 读入（有 Content-Length 按长读，否则限长读）；超 `scMaxEachPostBytes.To` → **413**；seq 解析失败 → **500**；入 uploadQueue 失败 → **500**；body 为空时响应补 `Cache-Control: no-store`；成功 **200**。
  - POST 无 seq：**stream-up 上行**。请求 body reader 推入 uploadQueue（`nomore` 锁定，后续带 seq 请求被拒）；push 失败 → **409**；响应先回 **200**（`X-Accel-Buffering: no` + `Cache-Control: no-store`），此后按 `scStreamUpServerSecs.rand()`（缺省 `{20,80}`）秒间隔向响应写 `'X'` 重复 padding 心跳（仅当请求带 `Referer`，`hub.go:219-231`）。
  - 其他方法 → **405**；mode 与请求形状不符（如 packet-up-only 收 stream-up 形状）→ **400**（`hub.go:154-157`、`199-203`、`241-245`）。
- 响应写路径：每次 Write 后立即 Flush（`hub.go:413-424`），写端关闭即连接载体关闭。
- uploadQueue（`upload_queue.go`）：seq 最小堆重排，`nextSeq` 跟踪期望序号；失序包入堆等待，堆深超 `scMaxBufferedPosts`（缺省 30，`config.go:162-168`）报错拆连接；支持部分读（半包回堆）；stream-up 的 reader 包一旦到达即独占读端（`nomore`）。Push 不检查 seq；`Read` 弹出的 `packet.Seq < nextSeq`（已消费重复）既不匹配消费分支也不匹配失序分支，循环静默丢弃（`upload_queue.go:97-121`）——两端参考实现（core 与 rs）都容忍客户端同 seq 重发，重复不会复制数据流；失序堆深超限才会拆连接。
- 每代理连接一个 session；一个 session 恰好一条 GET 下行 + （分体模式时）一或多个上行请求。

### 10.7 状态码汇总（服务端）

| 状态码 | 触发 |
|--------|------|
| 200 | 成功（OPTIONS 预检、packet-up POST、stream-up POST、GET 下行首响应） |
| 400 | padding 空/越界、mode 与请求形状不符、body 读失败 |
| 404 | host 不匹配（配置时）、path 前缀不匹配 |
| 405 | 非 GET/POST 方法 |
| 409 | stream-up body 推入 uploadQueue 冲突 |
| 413 | packet-up 载荷超 `scMaxEachPostBytes.To` |
| 500 | seq 解析失败、push 内部失败 |

### 10.8 配置缺省值汇总（v26.10.17）

| 配置 | 缺省 | 出处 |
|------|------|------|
| `xPaddingBytes` | {100, 1000} | `xpadding.go:179-188` |
| `scMaxEachPostBytes` | {1000000, 1000000} | `config.go:140-149` |
| `scMinPostsIntervalMs` | {30, 30} | `config.go:151-160` |
| `scMaxBufferedPosts` | 30 | `config.go:162-168` |
| `scStreamUpServerSecs` | {20, 80} | `config.go:170-179` |
| `serverMaxHeaderBytes` | 8192 | `config.go:207-213` |
| `uplinkHTTPMethod` | POST | `config.go:132-138` |
| `mode` | ""（auto 裁决） | `dialer.go:332-341` |

### 10.9 XUN 实现口径

- 首版实现集：三模式 + auto 裁决、h1/h2、path/path/body placement、`repeat-x` padding（query-in-header 缺省形态 + 响应 `X-Padding`）、downloadSettings、CORS/OPTIONS、§10.7 全部状态码、缺省 chrome/fetch 头集（固定 UA，与 xray-core 的行为差异）。
- h1 下行分帧按 RFC 9112 §6.3 裁决：chunked 优先（此时忽略 Content-Length），其次有效 Content-Length（重复行须一致，冲突/畸形 → InvalidData 断链，fail-closed），否则读至连接 EOF；下载 GET 携带 `Connection: close`（对齐 Go `DisableKeepAlives` 线上形态，`dialer.go:272`）。
- packet-up 的同一 seq 最多换一次新连接。h1 仅在读取前一 POST 的响应时遇到传输错误、当前请求尚未开始写入时重发；前一响应被拒绝或格式错误则断链。开始写当前请求头后，写头、写 body 或 flush 失败均断链，即使首次写入就返回错误也不重发：分层传输可能已向底层写出部分字节。h2 仅在 begin 相位（就绪等待或 HEADERS 发出前）失败时重发，body 或响应相位失败即断链。
- 不实现（非目标/缓做，见设计文档 §4）：h3、UDP、browser dialer、xmux、placement 变体、`tokenish`/obfs padding、`uplinkHTTPMethod` 自定义。

## 11. 标准 TLS（`security: tls`）线级事实

> 行为对齐源码基线：xray-core v26.10.17（本地源码树 `xray-core-src/`）；互通二进制 pin：v26.11.9。

### 11.1 TLS 层与传输层的叠放次序

TLS 是**最外层**：握手跑在 TCP 连接上，传输升级（WebSocket / HTTPUpgrade / XHTTP 的 HTTP 承载）再叠在加密流之上。

- `transport/internet/tcp/dialer.go:33-89`：TCP 连上后先做 TLS 握手，随后才叠 TCP 头伪装。
- `transport/internet/websocket/dialer.go:70-73`：`NetDialTLSContext` 内先 TLS 握手、再发 WebSocket 升级请求。
- `transport/internet/httpupgrade/dialer.go:65-75`：同 ws 形状。
- `transport/internet/splithttp/dialer.go:118-143`：每条 HTTP 连接各自一次 TCP 拨号 + 一次 TLS 握手。

### 11.2 服务器名（SNI 与证书校验名）

- `tlsSettings.serverName` 非空 → 用它（`transport/internet/tls/config.go:418-420` 的 `parseServerName`）。
- 为空 → 用拨号地址的**主机部分**（不含端口；`tls.WithDestination` 取 `dest.Address.String()`，`config.go:493-499`）。
- 该名字同时是 SNI 与证书的主机名校验名；IP 字面量不发 SNI（RFC 6066 §3），但仍作校验名。

### 11.3 ALPN

- 配置了 `tlsSettings.alpn` → 用它。
- 未配置时按传输取缺省：`tcp` → `["h2", "http/1.1"]`（`tls/config.go:426-428`）；`ws` / `httpupgrade` → `["http/1.1"]`（`tls.WithNextProto("http/1.1")`，仅在未配置时生效，`config.go:508-514`）；`xhttp` → 同样取 `["h2", "http/1.1"]` 缺省（`splithttp/dialer.go:112-114` 未传 `WithNextProto`）。

### 11.4 XHTTP 的 HTTP 版本裁决

`splithttp/dialer.go:82-99` 的 `decideHTTPVersion`：

```text
reality            → "2"（h2）
无 TLS              → "1.1"
有 TLS：
  配置的 alpn 恰好一项且为 "http/1.1" → "1.1"
  配置的 alpn 恰好一项且为 "h3"       → "3"
  其余（含空列表、多项）              → "2"（h2）
```

注意读的是**配置值**（`tlsConfig.NextProtocol`），不是协商结果。

### 11.5 信任源

- `tlsSettings.certificates` 的每个 `certificate` 都追加进信任池（`tls/config_other.go:12-...` 的 `getCertPool`）。
- `disableSystemRoot: true` → 只用配置的证书（`loadSelfCertPool`）。
- 否则 = 系统根 + 配置的证书。

### 11.6 校验语义（Go `crypto/x509`）

- 主机名只查 SAN：域名查 `dNSName`、IP 目标查 `iPAddress`；**不回退 CN**。
- 服务端必须发完整链；不做 AIA 补链。
- 有效期检查 leaf 与全部中间证书；锚自身按定义可信。
- leaf 与链上证书逐张查 `serverAuth` EKU（无 EKU 扩展 = 任意用途）。
- 中间证书必须是 CA（v3 需 `basicConstraints` 且 `cA=true`）且 `keyUsage` 含 `keyCertSign`。
- 锚（即根）在 `isValid(rootCertificate, ...)` 下**不要求** CA 位（该约束只作用于中间证书，`verify.go:496`）。
- `nameConstraints`（RFC 5280 §4.2.1.10）：CA（含作为锚的根）的约束作用于其下方全部证书的 SAN 条目。`permittedSubtrees` 为空列表时**不限制**（`checkNameConstraints` 的 `ok` 初值为 true），`excludedSubtrees` 恒生效；DNS 与 IP 按类别独立判断；DNS 约束的前导 `.` 要求名字至少再多一个标签；`GeneralSubtree` 的 `minimum`/`maximum` 被忽略；约束比较预算 250,000 次（`MaxConstraintComparisions` 缺省）。约束失败的候选路径被剪枝而非整体报错。
- `nameConstraints` 解析期就拒绝两类证书：两个子树字段都缺失/都为空，以及 IP 约束的掩码不是「连续 1 后连续 0」。`critical` 约束使用未支持的名字形式（如 `directoryName`）时，证书进入 `UnhandledCriticalExtensions`；非 critical 时该子树被忽略而不是报错。

### 11.7 `allowInsecure`

`allowInsecure` 是**配置期硬错误**（`infra/conf/transport_security.go:362-364`），替代路径是 `pinnedPeerCertSha256` / `verifyPeerCertByName`。

### 11.8 记录层与握手字节

- ClientHello 记录版本 `0x0301`（Go `conn.go:1014-1024`：`c.vers` 为 0 时取 `VersionTLS10`）。
- TLS 1.3 的加密记录版本冻结为 `0x0303`（Go `conn.go:518-536`）。
- `CertificateVerify` 签名内容（RFC 8446 §4.4.3）：`64 * 0x20 || "TLS 1.3, server CertificateVerify" || 0x00 || transcript_hash`，transcript 截止到 `Certificate`。
- 服务端的组选择（`handshake_server_tls13.go:217-247`）：先按「客户端是否发了 key_share」稳定排序，再把后量子组前置；故客户端只发 X25519 key_share 时服务端选 X25519，**不会**发 HelloRetryRequest。
- 记录层关闭：只有 `warning` 级 `close_notify`（description 0）表示对端半关闭，收到后读侧先交付已解出的明文，随后返回 EOF；其他 alert（含 `warning` 级）都是错误。裸 TCP EOF 仅在记录边界（无残留字节）时算正常 EOF，残留记录头或半条记录一律按截断处理（`unexpected EOF`）。

### 11.9 XUN 客户端实现口径

- 信任源：内置 Mozilla 根集（编译期常量，`webpki-roots`）+ `tlsSettings.certificates`；`disableSystemRoot` 时只用后者。不做系统根、不做 AIA 补链、不做 OCSP/CRL。
- 不实现 `allowInsecure`（配置期报错，与上游同步）与 `pinnedPeerCertSha256`（配置期报错，不静默忽略）；客户端证书（mTLS）不做。
- 其余未实现的上游 `tlsSettings` 键（`verifyPeerCertByName`、`verifyPeerCertInNames`、`fingerprint`、`minVersion`/`maxVersion`、`cipherSuites`、`curvePreferences`、`rejectUnknownSni`、`enableSessionResumption`、`masterKeyLog` 与 ECH 三键）同样在**解析期**报错（`deny_unknown_fields`），因为它们都会改变 wire 或安全判定；不静默降级为缺省行为。
- ALPN 缺省值与 §11.3 一致：`tcp` / `xhttp` 用 `["h2", "http/1.1"]`，`ws` / `httpupgrade` 用 `["http/1.1"]`；`downloadSettings` 的 TLS 下行连接用 `["h2", "http/1.1"]`。xhttp 的 HTTP 版本仍按 §11.4 从**配置值**裁决，不通过收窄客户端 offer 实现。
- 密码学覆盖：证书链签名 RSA PKCS#1 v1.5（SHA-256/384/512）、RSA-PSS（SHA-256/384/512，用于 `CertificateVerify`）、ECDSA P-256/P-384、Ed25519；SHA-1 与 P-521 不支持。
- 密码套件只提供 SHA-256 族（`TLS_AES_128_GCM_SHA256`、`TLS_CHACHA20_POLY1305_SHA256`）：本仓 TLS 1.3 状态机的 transcript 哈希与 HKDF 哈希固定为 SHA-256，`TLS_AES_256_GCM_SHA384` 无法验证。
- 套件协商强制 fail-closed：指纹 offer 仍保留 `0x1302`（JA3/JA4 伪装需要），但客户端在 ServerHello 中看到 `0x1302` 直接握手失败，且拒绝服务端选择自己未 offer 的套件（RFC 8446 §4.1.3）；服务端候选集永不包含 `0x1302`。`realitySettings.cipherPreference` 只接受 `aes128gcm` / `chacha20poly1305`，`aes256gcm` 在解析期报错。
- 客户端只发 X25519 key_share（`supported_groups` 亦只列 X25519），据 §11.8 服务端不会因此发 HelloRetryRequest。
- `nameConstraints` 只强制 `dNSName` 与 `iPAddress`，锚（`tlsSettings.certificates` 或内置根）自带的约束同样生效。约束语法错误在证书解析期拒绝整张证书（与 Go 一致）；`critical` 约束含 `rfc822Name`/`uniformResourceIdentifier` 等未强制形式时按未处理关键扩展拒绝该证书（比 Go 更严，fail-closed）；非 critical 的未支持子树被跳过（与 xray-core 的行为差异，已登记）。约束失败的候选链剪枝，全部失败时回报首个约束错误。
- 记录层关闭语义（§11.8）由标准 TLS 流与 REALITY 外层传输共同实现：已认证的 `close_notify` 之后读侧 EOF，写方向保持可用。

### 11.10 入站 TLS 终结（服务端）实现口径

- 证书选取：`tlsSettings.certificates` 中**第一条** `usage` 为空或 `encipherment`、且同时带 `certificate` 与 `key` 的条目（对齐 core `BuildCertificates`，`transport/internet/tls/config.go:49-81`）；该条目的 `certChain` 作为附加中间链随 Certificate 消息发送（leaf 在前）。无匹配条目 → 启动期报错，不静默降级为明文；`validate` 走同一构造路径，故「校验通过」即「能启动」。
- 证书条目字段口径：`certificate` 只接受**单个** PEM 证书（上游把 leaf+中间链整体放进 `certificate` 行数组的写法在本仓启动期报错）；中间链放 `certChain`（rs 扩展键，上游 `TLSCertConfig` 无此字段）；文件路径写法（`certificateFile`/`keyFile`）与 `ocspStapling`/`buildChain`/`oneTimeLoading` 均在解析期报错（`deny_unknown_fields`），不会静默变成「没有证书」或「不发中间链」。
- 私钥与签名方案：按 PEM label（`PRIVATE KEY` / `RSA PRIVATE KEY` / `EC PRIVATE KEY`）与 PKCS#8 OID 分派；支持 RSA-PSS-SHA256（0x0804）、ECDSA P-256（0x0403）/ P-384（0x0503，签名 DER 编码）、Ed25519（0x0807）。服务端只使用客户端 `signature_algorithms` 中出现的方案（RFC 8446 §4.2.3），无交集则拒绝握手。
- 密钥交换：只支持 X25519，且**不发 HelloRetryRequest**。Go 客户端即使首选 X25519MLKEM768 混合组，也会同时发送纯 X25519 key share（`crypto/tls/key_schedule.go` 的 hybrid `keyShares` 返回 `[hybrid, x25519]` 两条），因此不会因缺 share 触发 HRR。
- ALPN：配置为空时取上游缺省 `["h2", "http/1.1"]`（`transport/internet/tls/config.go:426-427`，对全部传输生效），非空时按服务端配置优先序取第一个与客户端 offer 的交集（RFC 7301 §3.2）。与 Go `negotiateALPN` 一致：客户端**没有发** ALPN 扩展时服务端不选协议、握手继续；客户端发了 offer 但无交集才拒绝握手。
- 密码套件：在客户端提供的套件内按 CPU 偏好选择 SHA-256 族（`TLS_AES_128_GCM_SHA256` / `TLS_CHACHA20_POLY1305_SHA256`），与客户端共用同一套件表；`TLS_AES_256_GCM_SHA384` 不支持也永不选择（见 §11.9），即使客户端只提供该套件也按“无可用套件”拒绝握手。
- 叠放次序与超时：TLS 是最外层（§11.1），对 tcp/ws/httpupgrade/xhttp 全部生效；TLS 握手与随后的传输升级头各有自己的 60s 整段预算，对齐 core 默认 `policy.handshake`。
- Ed25519 边界：rs 服务端可用 Ed25519 证书终结且 Go 客户端接受；但 rs 标准 TLS 客户端不 offer 0x0807，且 `verify_certificate_verify` 对 Ed25519 显式返回不支持，故 rs↔rs 的 Ed25519 组合不可用。
- 不做：客户端证书（mTLS）、OCSP/CRL、TLS 1.2、会话复用 / 0-RTT。
