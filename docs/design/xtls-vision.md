# XTLS Vision 支持设计方案

> 行为对齐目标：xray-core v26.10.17（源码参考树 `xray-core-src/`）
> 前置依赖：TLS 客户端指纹模拟（`crates/xray-tls/src/fingerprint/`）

## 目录

1. [概述](#1-概述)
2. [背景知识](#2-背景知识)
3. [技术原理](#3-技术原理)
4. [架构设计](#4-架构设计)
5. [模块划分](#5-模块划分)
6. [关键流程](#6-关键流程)
7. [测试策略](#7-测试策略)
8. [注意事项](#8-注意事项)

---

## 1. 概述

### 1.1 目标

为 XUN 添加 XTLS Vision (`xtls-rprx-vision`) 支持，实现与 xray-core 的互通（有意行为差异已登记）。

### 1.2 范围

- 服务端 Vision 支持
- 客户端 Vision 支持
- 与现有 REALITY 层的集成

---

## 2. 背景知识

### 2.1 什么是 XTLS

XTLS (Xray TLS) 是一种流量优化技术，核心思想是：

> **避免对已加密的 TLS 流量进行二次加密**

传统代理的数据流：
```
用户数据 → TLS加密 → 代理协议加密 → 传输 → 代理协议解密 → TLS解密
```

XTLS 的数据流：
```
用户数据 → TLS加密 → [握手阶段代理加密] → 传输 → [数据阶段直接转发]
```

### 2.2 Vision 的由来

XTLS 经历了多个版本演进：

| 版本 | Flow 名称 | 状态 |
|------|-----------|------|
| XTLS v1 | `xtls-rprx-origin` | 已废弃 |
| XTLS v2 | `xtls-rprx-direct` | 已废弃 |
| XTLS v3 | `xtls-rprx-splice` | 已废弃 |
| **XTLS Vision** | `xtls-rprx-vision` | **当前版本** |

Vision 是目前唯一推荐使用的 XTLS 实现，解决了之前版本的流量特征问题。

### 2.3 为什么需要 Vision

1. **性能优势**: 减少 CPU 开销，避免重复加密
2. **流量特征**: Vision 通过 padding 机制消除可识别的流量特征

---

## 3. 技术原理

### 3.1 Vision 核心机制

Vision 的工作分为两个阶段：

```
┌─────────────────────────────────────────────────────────────┐
│                    Vision 工作流程                           │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  阶段1: TLS 握手阶段 (加密转发)                              │
│  ┌─────────┐    ┌─────────┐    ┌─────────┐                 │
│  │ Client│───▶│  Proxy  │───▶│ Target  │                 │
│  │         │◀───│(加密+填充)│◀───│         │                 │
│  └─────────┘    └─────────┘    └─────────┘                 │
│                                                             │
│  阶段2: 应用数据阶段 (直接转发)                              │
│  ┌─────────┐    ┌─────────┐    ┌─────────┐                 │
│  │ Client  │───▶│  Proxy  │───▶│ Target  │                 │
│  │         │◀───│ (直通)   │◀───│         │                 │
│  └─────────┘    └─────────┘    └─────────┘                 │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

### 3.2 TLS 内层检测

Vision 需要检测内层 TLS 握手状态，判断何时切换到直接转发模式：

| TLS Record Type | 值 | 说明 |
|-----------------|-----|------|
| ChangeCipherSpec | 0x14 | 密钥切换信号 |
| Alert | 0x15 | 告警消息 |
| Handshake | 0x16 | 握手消息 |
| ApplicationData | 0x17 | 应用数据 |

**切换条件**: 发送侧遇到**完整**的 TLS ApplicationData 记录（首 3 字节 `17 03 03`）且流已识别为 TLS 时，对该帧做最后一次 padding，command 置 `End(0x01)`；仅当 ServerHello 中确认 TLS 1.3 AEAD（supported_versions `00 2b 00 02 03 04` 且 cipher ∈ 1301–1304）即 EnableXtls 时，command 置 `Direct(0x02)` 并转入直接转发；接收侧在解析到 command `0x02` 时切换为原始字节直读。TLS 1.2 内层只 `End` 不 `Direct`。

**分片口径（与 xray-core 的有意行为差异）**：ServerHello 记录体被 TCP 分片时，rs 在累计缓冲（以记录长度为界，封顶 16 KiB）上解析 cipher 并搜索 supported_versions marker，分片不影响直转判定；core 仅在携带记录头的同一读取块内一次性解析（`xray-core-src/proxy/proxy.go:636-654`），分片时静默放弃直转、终身保持 padding。rs 为修复性增强：直转判定只决定本端何时停止 padding，方向切换仍由 command `0x02` 通知对端，互通不受影响。行为钉子：`crates/xray-proxy/src/handler/vision/filter.rs` `mod tests`（`fragmented_cipher_and_marker_in_second_chunk_enable_xtls` 等分片与单块对照用例）。

### 3.3 Padding 机制

Vision 使用 padding 来消除流量特征：

```
┌────────────────────────────────────────────────────────────────────────┐
│                      Vision 帧格式　　　　                     │
├────────────────────────────────────────────────────────────────────────┤
│ 首帧: [UUID 16B][command 1B][contentLen 2B][paddingLen 2B][content][padding] │
│ 后续: [command 1B][contentLen 2B][paddingLen 2B][content][padding]          │
│ command: 0x00 Continue / 0x01 End / 0x02 Direct（长度均 big-endian）          │
└────────────────────────────────────────────────────────────────────────┘
```

Padding 规则：
- 每方向首帧以 16 字节 VLESS UUID 开头（UUID = 账号 ID 字节），接收侧据此识别帧边界
- 发送侧在流被识别为 TLS 期间 long padding：contentLen < 900 时 paddingLen = rand(500) + 900 − contentLen（帧总长 ≈ 900–1399，抹平长度特征）；否则 paddingLen = rand(256)；上限 8192 − 21 − contentLen
- testseed 可配（默认 {900, 500, 900, 256}）；客户端请求头发出后立即先发一帧 padding-only 空载荷帧（`write_padding_only_frame`，隐藏请求头的长度签名）
- 遇到首个完整 AppData 记录后停止 padding（切换条件见 §3.2）

### 3.4 Flow 类型定义

```
Flow字段值: "xtls-rprx-vision"

VLESS Addon格式:
┌─────────────────────────────────────────┐
│ Addon Length (1byte)│
├─────────────────────────────────────────┤
│ Protobuf Encoded Addon Data         │
│├─ Flow (string): "xtls-rprx-vision"│
│ └─ Seed (bytes): 可选的随机种子      │
└─────────────────────────────────────────┘
```

flow 为空时 addon 不编码（长度字节写 0）；响应头 addon 恒为空（服务端不回显 flow）。

---

## 4. 架构设计

### 4.1 整体架构

Vision 未引入新 crate；字节级核心落在 xray-proxy 的 `handler/vision/`，flow 的 wire 表示在 xray-vless：

```text
┌──────────────────────────────────────────────────────────────┐
│  xray-bin（入口/编排）                                       │
├──────────────────────────────────────────────────────────────┤
│  xray-proxy                                                  │
│   handler/vision/      Vision 帧编解码 / TLS 检测 / 直通切换 │
│   handler/flow.rs      服务端 flow 路由（账号匹配/防降级）   │
│   handler/reality/vless.rs  服务端 Vision 分支（padding 帧） │
│   handler/reality/outbound.rs 客户端包装 into_vision_stream  │
├──────────────────────────────────────────────────────────────┤
│  xray-vless   addons.rs：flow 的 addon protobuf 编解码       │
├──────────────────────────────────────────────────────────────┤
│  xray-reality  transport.rs：直通方向 raw copy（绕过记录层） │
│  xray-tls / xray-transport / xray-core（错误聚合 facade）    │
└──────────────────────────────────────────────────────────────┘
```

### 4.2 数据流架构

```
入站连接                出站连接
    │▲▼                                                    │
┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐
│ REALITY │───▶│  VLESS  │───▶│ Vision  │───▶│ Freedom │
│  解密   │    │  解析   │    │  处理   │    │  出站   │
└─────────┘    └─────────┘    └─────────┘    └─────────┘│              │
                    ▼              ▼
              ┌─────────┐    ┌─────────┐
              ┌─────────┐
              │ Addon   │    │ TLS状态 │
              │ 解析    │    │ 机器    │
              └─────────┘    └─────────┘
```

---

## 5. 模块划分

### 5.1 实现落点

Vision 不在 `xray-vless` 设 `vision/` 子模块，落点如下：

- `crates/xray-proxy/src/handler/vision/`——帧编解码（`codec.rs`，VisionWriter/VisionReader）、内层 TLS 检测状态机（`filter.rs`）、共享状态与 padding 策略（`mod.rs`）、直通切换（VisionShared/DirectHook，对应 xray-core 的 `TrafficState`）；
- `crates/xray-vless/src/addons.rs`——flow 的 addon protobuf 编解码（`xtls-rprx-vision` 常量在此）；
- `crates/xray-proxy/src/handler/flow.rs`——服务端 flow 路由（账号匹配、TCP-only、防降级拒绝）；
- `crates/xray-proxy/src/handler/reality/{vless,outbound}.rs`——入站 Vision 分支与客户端 `into_vision_stream`；
- `crates/xray-reality/src/transport.rs`——RealityTransport 按方向 raw copy（直通时绕过外层记录层加解密）。

### 5.2 模块职责

| 模块 | 职责 |
|------|------|
| `xray-proxy::vision` | padding 帧封包/解包、内层 TLS 记录检测、直通切换与 DirectHook |
| `xray-vless::addons` | flow/seed 的 addon protobuf 编解码 |
| `xray-proxy::handler::flow` | flow 校验与 Vision 路由决策 |
| `xray-reality::transport` | 直通方向的原始字节拷贝 |

### 5.3 集成落点

- **5.3.1 addon/flow**：addon protobuf 编解码位于 `crates/xray-vless/src/addons.rs`；`VlessRequest` 不增加 flow 字段——flow 经 addon 携带。
- **5.3.2 handler 集成**：路由决策在 xray-proxy 的 `handler/flow.rs`；两侧接线在 `handler/reality/vless.rs` 与 `handler/reality/outbound.rs`。
- **5.3.3 配置**：客户端 `users[].flow` 与服务端 `clients[].flow`（xray-bin `config.rs` 与 xray-proxy `config.rs` 的客户端解析）。

---

## 6. 关键流程

### 6.1 服务端处理流程

```
┌─────────────────────────────────────────────────────────────┐
│                  服务端 Vision 处理流程                      │
└─────────────────────────────────────────────────────────────┘

1. 接收 VLESS 请求
        │
        ▼
2. 解析 Addon，提取 Flow 类型
        │
        ├─── flow == "" ──────▶ 普通 VLESS 模式
        │▼
3. flow == "xtls-rprx-vision"
        │
        ▼
4. 初始化 Vision Filter (加密模式)
        │
        ▼
5. 转发数据，同时检测 TLS 记录
        │
        ├─── 检测到 Handshake (0x16) ──▶ 继续加密转发
        │
        ▼
6. 检测到完整 ApplicationData (0x17) 记录
        │
        ▼
7. 最后一次 padding 后 command=End；TLS1.3(AEAD) 时 command=Direct
   并切换直接转发
        │
        ▼
8. 后续数据剥离 REALITY/TLS 包装后原始透传，不再加解密
```

### 6.2 客户端处理流程

```
┌─────────────────────────────────────────────────────────────┐
│                  客户端 Vision 处理流程                      │
└─────────────────────────────────────────────────────────────┘

1. 构建 VLESS 请求 (含 flow="xtls-rprx-vision")
        │
        ▼
2. 发送请求头 + Addon
        │
        ▼
3. 初始化 Vision Filter
        │
        ▼
4. 发送用户数据 (添加 Padding)
        │
        ├─── 前 N 个包添加随机 Padding
        │
        ▼
5. 检测内层 TLS 状态
        │
        ├─── Handshake 阶段 ──▶ 加密 + Padding
        │
        ▼
6. 检测到 ApplicationData
        │
        ▼
7. 切换到直接转发模式
        │
        ▼
8. 后续数据直接透传
```

### 6.3 TLS 检测与直通切换状态机

读取方向的状态机（`handler/vision/codec.rs` 的 `ReadState`，每方向独立）：

```mermaid
stateDiagram-v2
    [*] --> Probe: 每方向首帧带 16B UUID 前缀
    Probe --> FrameHeader: UUID 匹配，剥除前缀进入帧态
    Probe --> Plain: UUID 不匹配（非 Vision 形状，防御性直读）
    FrameHeader --> FramePayload: 读 5B 帧头（command/contentLen/paddingLen）
    FramePayload --> FrameHeader: command=0x00（继续 padding 帧）
    FramePayload --> Plain: command=0x01（padding 结束）
    FramePayload --> Plain: command=0x02（对端已直通，触发 DirectHook）
    FramePayload --> Plain: 未知 command（同 xray-core 退出帧态）
```

写向切换要点：首包检测内层 TLS 记录，仅 TLS 1.3 AEAD 套件启用直通（TLS 1.2 及以下永不直通）；确认后写向发 `command=0x02` 并对底层流改原始拷贝（REALITY 记录层旁路，经 `DirectHook` 通知宿主）。

线序不变量（与 xray-core `switchToDirectCopy` 的线序布局一致）：加密区恰止于 DIRECT 帧尾——写向发出 `command=0x02` 帧后、直通切换生效前排队的字节必须留在写侧，不得经仍加密的传输层排空；待切换生效（帧已入传输层加密队列、hook 触发）后再裸传。违反该不变量时，读侧会把帧尾之后的未解密密文按裸数据透传，表现为内层 TLS `decryption failed`（该问题曾由 rs↔rs 直通拷贝用例捕获并修复；该用例当前 NOT-RUN）。

### 6.4 Padding 处理流程

```
发送方向:
原始数据 ──▶ 组帧 [command 1B][contentLen 2B][paddingLen 2B][content][padding]
            （每方向首帧前再加 16B UUID；帧格式与 padding 规则见 §3.3）

接收方向:
接收数据 ──▶ 识别首帧 UUID(16B) ──▶ 逐帧读 5B 帧头
            ──▶ 取 content、跳过 padding ──▶ command=0x01/0x02 退出帧态
            （0x02 同时切换为原始字节直读，见 §3.2）
```

---

## 7. 测试策略

### 7.1 单元测试

| 对象 | 测试内容 |
|------|----------|
| `xray-vless::addons` | Flow addon 编解码 roundtrip |
| `xray-proxy/src/handler/vision/` | 帧编解码、TLS 检测状态机、直通切换、双向回环 |

### 7.2 集成测试

```
测试场景矩阵:

┌─────────────────┬─────────────┬─────────────┬─────────────┐
│场景        │ 内层协议    │ Flow 类型   │ 预期行为    │
├─────────────────┼─────────────┼─────────────┼─────────────┤
│ HTTPS 网站访问  │ TLS 1.3     │ vision│ 握手后直通  │
│ HTTP 网站访问   │ 无TLS      │ vision      │ 全程加密    │
│ 普通 VLESS      │ 任意        │ (空)        │ 全程加密    │
│ 长连接          │ TLS 1.3     │ vision      │ 正确切换    │
│ 短连接          │ TLS 1.3     │ vision      │ 正确处理    │
└─────────────────┴─────────────┴─────────────┴─────────────┘
```

### 7.3 互操作性测试

与 xray-core 的双向互通及 XUN 回环测试：

| 客户端 | 服务端 | 测试文件 |
|--------|--------|----------|
| XUN | xray-core | `transport_interop.rs`（TCP 数据往返）、`xudp_interop.rs`（XUDP） |
| xray-core | XUN | `transport_interop.rs`（TCP 数据往返）、`xudp_interop.rs`（XUDP） |
| XUN | XUN | `xudp_interop.rs`（XUDP） |

### 7.4 性能测试

性能与资源验收由四条验收线承载（`perf_baseline.rs` 的 `assert_acceptance` 强制）；Vision 与普通 VLESS 的同轮对照包含在其吞吐与延迟口径内。

---

## 8. 注意事项

### 8.1 安全考虑

| 风险 | 说明 |缓解措施 |
|------|------|----------|
| 流量特征 | 切换点可能产生特征| 使用 Padding 平滑过渡 |
| 时序攻击 | 握手时间可被分析 | 添加随机延迟 |
| 降级攻击 | 强制禁用 Vision | 服务端策略控制 |

### 8.2 兼容性考虑

- **TLS 版本**: 主要针对 TLS 1.3 优化，TLS 1.2 需额外处理
- **ALPN**: 需正确处理 h2/http1.1 协商
- **0-RTT**: TLS 1.3 Early Data 需特殊处理

### 8.3 边界情况

1. **非 TLS 流量**: 内层不是 TLS 时，全程保持加密模式
2. **TLS 握手失败**: 内层握手失败时的错误处理
3. **连接中断**: 切换过程中连接断开的清理
4. **大数据包**: 超过 MTU 的数据包分片处理

### 8.4 性能优化建议

本节不罗列无实测依据的优化方向；性能验收由四条验收线承载（`perf_baseline.rs` 的 `assert_acceptance` 强制）。

### 8.5 调试建议

- 添加详细的状态转换日志
- 提供 TLS 检测结果的调试输出
- 支持禁用 Vision 的调试开关

---

## 附录

### A. 参考资料

- [Xray-core Vision 实现](https://github.com/XTLS/Xray-core)
- [XTLS Vision 设计文档](https://github.com/XTLS/Xray-core/discussions/1295)
- [TLS 1.3 RFC8446](https://tools.ietf.org/html/rfc8446)
