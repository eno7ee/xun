# mux.cool 多路复用设计文档

> 行为对齐目标：xray-core v26.10.17（源码参考树 `xray-core-src/`）
> 本文只做 mux.cool 的架构与语义设计，wire 格式字节级细节不在本文展开。

## 1. 概述

### 1.1 背景与目标

XUN 每个目标连接都需要完整的 REALITY+TLS 握手，高并发短连接场景下建连成本高。

目标：单条 REALITY 隧道承载多个并发 TCP 流，`Command::Mux` 双向可用，验收判据为与 xray-core 的双向 interop。

### 1.2 范围

- **实现**：mux.cool TCP 流复用（客户端复用管理器 + 服务端解复用）。
- **不实现**：反向复用（v1.rvs.cool）、KeepAlive 主动发送。UDP over mux（XUDP）属于实现范围，设计独立成篇。

## 2. wire 摘要

帧结构与方向语义要点：

- 帧由元数据（`MetaLen` 前缀，≤512）与可选载荷块（`ChunkLen` 前缀，流类型每帧 ≤8192 B）组成；
- 客户端→服务端：首帧 New（带目标），后续 Keep，结束 End；服务端→客户端全部 Keep，结束 End（上游错误置 option `0x02`）；
- VLESS 请求头 `command = 0x03` 时**不携带地址/端口**（`xray-vless::protocol` 的解析/写出为此设专门分支）；
- 未知会话的 Keep 回 End 并丢弃载荷；未知 Status 断链。

## 3. 架构设计

```mermaid
graph TD
    subgraph xray-vless
        CODEC[mux 帧编解码 mux.rs]
    end
    subgraph xray-proxy 客户端
        MM[MuxManager 复用管理器]
        TW[隧道写任务 writer task]
    end
    subgraph xray-proxy 服务端
        DEMUX[解复用循环]
        RELAY[每会话中继任务]
    end
    SOCKS[SOCKS 入站] -->|目标连接| MM
    MM -->|Command::Mux| RO[RealityOutbound]
    RO -->|REALITY 隧道| CODEC
    CODEC --> TW
    DEMUX -->|按会话分发| RELAY
    RELAY --> DISP[dispatcher.connect_tcp]
```

### 3.1 帧编解码（`crates/xray-vless`）

- `mux.rs`（或 `mux/` 子模块）定义 `FrameMetadata`、`Frame`、`SessionStatus`、`SessionOptions` 及 parser/builder，`bytes` 零拷贝风格与现有 VLESS codec 一致。
- 解析有界纪律：`MetaLen > 512` 拒绝、地址类型/域长有界、载荷按 `ChunkLen` 有界读取；越界错误一律断链（与 xray-core 行为一致）。
- VLESS 请求头编解码为 `Command::Mux` 加分支：不写/不读端口与地址。服务端解析到该命令时以 `v1.mux.cool` 语义处理，不要求调用方提供地址。
- 金标：mux.cool 字节样例直接作为编解码单元测试向量。

### 3.2 客户端复用管理器（`crates/xray-proxy`）

- `MuxManager` 持有若干条复用隧道（初始 1 条），对外暴露 `connect(dest) -> MuxStream`；底层经 `RealityOutbound::connect_with_command(dest, Command::Mux)` 建立隧道（该调用支持 command 参数化，配合 §3.1 的头部分支）。
- 会话 ID：每隧道独立计数器，从 1 递增（u16，对齐 xray-core）；ID 空间耗尽或并发超限时新建隧道而非复用。
- 首帧口径：`MuxStream` 创建即缓存待发数据，写任务在首包就绪或 100 ms 超时后发出 New 帧（带/不带载荷）。
- 背压：出站采用每隧道单条有界命令队列（1024 项，32 KiB 块下 ≈32 MiB，`poll_reserve` 挂起）；xray-core 侧对应机制为每流 64 KiB 管道上限（`pipe.WithSizeLimit(64*1024)`）。入站每流队列 32 × 32 KiB ≈ 1 MiB，慢流经队列满阻塞隧道读循环（与 xray-core 相同的串行复用队头阻塞语义），单流阻塞不影响其他流入帧。
- 隧道写路径：每隧道一个写任务，独占隧道写半部；隧道关闭时写任务显式 shutdown 写向（tokio split-halves 下仅 drop 不传播 EOF）。读路径每隧道一个帧循环，按 SessionID 分发到流接收通道；会话关闭发 End；收到对端 End 即关闭对应会话，未知会话的 Keep 回 End 并丢弃载荷、未知会话的 End 静默忽略。
- 隧道健康与重建：帧循环错误或对端断开 → 整隧道所有流立即出错关闭（不做流迁移）；空闲监测取 16 s 口径（活跃会话为空且期间无新分配即关闭隧道，xray-core `CloseIfNoSessionAndIdle` 口径）。`connect` 遇到不可用隧道时自动换新隧道重试一次。
- 配置面：出站增加 `mux` 配置（`enabled`/`concurrency`），语义对照 xray-core `outbound.handler.go`（v26.10.17）：`concurrency < 0` 禁用 mux、`0` 取默认 8、正值即单隧道并发上限，另有单隧道生命周期上限 128（xray-core `MaxConnection`）；mux 与 Vision flow 的组合按双闸门处理（见下节），`concurrency` 语义见 `config/outbound.rs` 的 `effective_concurrency`。

### 3.3 服务端解复用（`crates/xray-proxy`）

- 入口统一收敛在 `handler/session.rs` 的 `Command::Mux` 分支（plain 与 Vision 两臂），响应头照发后进入 `mux_inbound::serve` 帧循环；随请求头同批到达的 mux 帧字节作为帧解析器的种子缓冲。Vision 账户 + mux 请求不做一刀切拒绝：按账户级闸与传输级网络闸（`account_limit` ∩ `ctx.mux_network_limit`）的交集处理，Vision 隧道限 UDP。
- New 帧：`dispatcher.connect_tcp` 建立目标连接，每会话一个中继任务；New 携带载荷则先行写入；纯元数据 New 同样立即开会话（xray-core `handleStatusNew` 先 Dispatch 后看 option）；SessionID 重复 New 直接覆盖表项，被替换会话经命令通道关闭自行退出（xray-core 此场景行为未定义，正常客户端 ID 单调递增不会触发）；服务端无会话新建超时/池化概念。
- Keep 帧：按 SessionID 投递（每会话 32 × 32 KiB ≈ 1 MiB 有界队列，满则阻塞帧循环，与 xray-core 串行复用的队头阻塞一致）；End：关闭会话；未知会话 Keep：回 End 并丢弃载荷；End 指向未知会话静默忽略；KeepAlive 只容忍；未知 Status：断链。
- 上游→客户端方向共用每隧道 512 块（≈16 MiB）有界队列向 TCP 施加背压。
- 上游失败语义（对齐 `common/mux/server.go`）：会话 dispatch 失败（含目标不可达）时断开整条隧道（`handleStatusNew` 返回错误即终止帧循环）；上游写失败时关会话并回 End+错误位；上游 EOF 时回 End（无错误位）。
- 客户端 End 为**双向全关**（xray-core `Session.Close` 对 input `Interrupt`、output `Close`），不保留 TCP 半关闭；服务端回 End 时错误位不置（xray-core 因 Interrupt 伪差会置位，但对端已关会话时不可观测）。
- 会话转发复用现有路由路径（mux 会话目标即 New 帧 Target，不经过 VLESS 头地址）；UDP-target New 进入 UDP 会话路径（空 GlobalID 固定目的会话、非空挂 XUDP 注册表）。
- 隧道级：单写任务串行出帧（服务端帧全 Keep）；空闲监测 60 s 口径（xray-core ServerWorker ticker）；帧解析有界纪律与客户端一致，任何解析失败断链。

### 3.4 客户端会话关闭可靠性

会话关闭的三层防线全部落在 `mux_outbound.rs`：

- **D1 `poll_shutdown` 保证入队**：改用与 `poll_write` 相同的 `PollSender::poll_reserve` + `send_item` 路径，队列满时返回 `Pending` 背压，入队成功才置 `shut_down`——这是 `AsyncWrite::poll_shutdown` 契约的本义。失败路径映射（规格，防实现歧义）：`poll_reserve` 返回 `Pending` 时 `poll_shutdown` 返回 `Pending`；`poll_reserve` 返回 `Ready(Err)`（writer 已退出/通道关闭）时映射为 `Ready(Ok)`——隧道已死，`kill()` 已对所有会话置 EOF，关闭语义已由兜底完成，不能重试也不能悬挂；`send_item` 失败（reserve 与 send 之间通道关闭）走同上映射，值随死隧道丢弃。唯一真实调用方 relay 的内部循环对 Pending 正确处理。
- **D2 `Drop` 保持 `try_send` 快路径**：常态（队列不满）下即时零成本；失败不指望自愈，交给 D3。与 D1 的交互：`shut_down` 仅在入队成功后置位，故 poll_shutdown Pending 期间流被 drop 时，Drop 的 `try_send` 是唯一一次入队，无双发；PollSender 的 `OwnedPermit` 持有中丢弃仅归还容量、不误发帧。
- **D3 写任务周期 GC**：`SessionSlot.tx` 是通往应用的入站数据通道；`mpsc::Sender::is_closed()` 为真当且仅当 receiver 被丢弃或有人调 `Sender::close()`。本文件无 `close()` 调用且 `rx` 唯一持有者是 `MuxStream`，故在本仓内 `is_closed()` 为真即表示应用已放弃该流（克隆 sender 不影响判定）。GC 周期 1s（远小于 idle 16s，每秒一次 O(active) 扫描），对 `tx.is_closed()` 的表项执行与 `TunnelCmd::Close` 完全相同的回收逻辑（复用同一代码路径保证幂等）。写任务的帧判定只看命令携带的 `SessionHandle` 相位与自身持有的待发 New 索引，不读会话表：`Open` 只在相位仍为 `Opening` 时进索引，`Data` 在相位不再是 `Opening` 时不发 New（索引项同时撤销），相位已终止时流自身在 `poll_write` 拒绝写入，因此已回收会话既不会被复活也不会产生 meta-only New。

幂等性（限定方向）：Close 迟到于 GC——`sessions.remove` 为 no-op、索引项撤销返回 false，不产生第二帧 End；GC 迟到于 Close——表项已删，扫描无对象。已回收会话此后收到的入站 Keep 走 unknown-session → ReplyEnd，可能产生第二帧 End：与 core 对 unknown-session End 的静默容忍一致，非新缺陷。被否决的备选：无界 Close 通道（违反内存上界纪律）、`Drop` 内 `tokio::spawn`（流可能在运行时外 drop，panic 面）、`Drop` 内轮询 PollSender（无 `cx`，不可行）。与 core 对照：core 的 End 经 64 KiB 有界 uplink pipe 阻塞式写入、从不静默丢弃——D1 即其在 Rust 单任务模型下的等价物。行为钉子见 §5。

## 4. 关键语义决策

| 决策 | 选择 | 依据 |
|------|------|------|
| 隧道内帧写并发 | 单写任务串行出帧 | 帧流无交错容隙，串行化最简且背压自然 |
| 流缓冲预算 | 64 KiB/流 | 对齐 xray-core pipe 尺寸上限 |
| 隧道空闲关闭 | 16 s（客户端） | 对齐 xray-core ClientWorker ticker |
| 隧道故障恢复 | 弃隧道、新流走新隧道 | xray-core 无流迁移语义；保持行为一致 |
| KeepAlive | 只容忍不发送 | xray-core v26.10.17 无发送方 |
| SessionID 重复 | 客户端义务，服务端按 ID 建表 | 对齐 xray-core `SessionManager::Add` 不检测重复 |

## 5. 行为钉子

| 行为 | 钉子 |
|------|------|
| 帧编解码 | `crates/xray-vless/src/mux.rs` 内单元测试；金标向量取 mux.cool 字节样例（New/Keep/End/错误 End/IPv4·IPv6·域名目标/8192 B 边界） |
| 负例断链 | `MetaLen` 超限、地址类型未知、载荷谎报长度、未知 Status 四类输入均断链且不 panic（风格对齐 `xray-tls/tests/malformed_handshake.rs`） |
| 双向 interop 与回环 | `xray-bin/tests/mux_interop.rs`：xray-core 客户端 mux → rs 服务端、rs 客户端 mux → xray-core 服务端、rs↔rs 回环；50 并发流共享单隧道 |
| 吞吐判据 | rs mux ≥ all-xray-core mux × 90%（与 xray-core mux 同轮对照） |
| 会话关闭可靠性 | `crates/xray-proxy/src/handler/mux_outbound.rs` `mod tests`：丢失-回收（饱和后 drop 流，End 最终发出且表项清空）、pending 取消（任意 GC/Open/deadline 顺序下无 meta-only New）、幂等窗口（恰一帧 End）、D1 背压与失败映射、弃置守卫（Open/Data/deadline 三臂共用相位判据，Data 不复活已回收会话——`test_data_for_reclaimed_session_never_announces`） |
| 服务端会话生命周期 | `crates/xray-proxy/src/handler/mux_inbound.rs` `mod tests`：重复 New 替换后旧上游的数据与 EOF 不达替换会话（属主令牌 + Detached 驱逐，`test_duplicate_new_old_upstream_never_reaches_the_replacement`）、客户端断开即展开全部会话上游而非等会话空闲预算（`test_client_disconnect_unwinds_session_upstreams_promptly`）、severed 锁存器为电平语义——丢失唤醒后仍拒绝在必死隧道上开新会话（`test_severed_latch_stops_the_frame_loop_without_a_wake`） |
| 回归 | 既有 VLESS 测试、`xray-bin/tests/mux_interop.rs`、全 workspace 测试不回退 |

## 6. 风险与开放问题

- mux.cool 存在历史版本差异（旧版 xray-core 的首帧行为等）；实现锚定 v26.10.17，interop 失败时先对照对端实际版本。
- 首帧 100 ms 口径依赖定时器精度；rs 侧为「首包就绪即发，否则定时兜底」，不发空 New 亦是合法优化（xray-core 客户端总是发首帧；服务端对「New 后长时间无载荷」有超时策略），interop 验证以 xray-core 服务端行为为准。
- 复用与 Vision 流控的叠加行为：xray-core 对 `Command::Mux` + XRV 有专门分支（padding/splice 语义）；rs 的 Vision 实现与该分支的对应关系是开放问题，现状见 `handler/vision/`。
- 单流大体积传输（如 100 MiB 先写后读的回环）可使管线停顿：各向有界缓冲总和小于传输体积时形成环形背压。复现：`mux_interop` 的 `rs_mux_loopback` 探针改为单流 100 MiB。真实客户端读写并发，不触发该形态；成因与对齐口径待查。
- 复用相对独立隧道的吞吐损耗不在逐跳交接成本。逐跳延迟追踪显示各跳服务时间均小；而两个「减少跳数」的结构性设计——TCP 会话中继经共享锁直写隧道写半部（绕过隧道写任务）、解复用帧循环内联快写会话上游（绕过会话中继唤醒）——在同一 50 流负载下均使 wall 变差约 7–10% 而 CPU 记账不变：前者的每块锁交接与丢失跨会话批写/读写流水线，后者的 split 双向锁干扰读路径，均超过了省去的唤醒；以有界自旋消唤醒（CPU 换延迟）亦无 wall 收益。隧道串行级（帧循环/隧道写任务）改专用单线程运行时，在同一负载下 wall 与 CPU 同样不变——环 RTT 的每跳交接多数仍落在共享运行时上的会话中继任务。任务切换同时承担了流水线重叠，单纯减跳不成立。块尺寸上限、队列深度、写批量等参数已实测饱和；中继读缓冲契约翻倍（32→64 KiB）在同一回环负载下 wall 与 CPU 亦不变：延迟受限环中下游永不背压，中继读每轮只拿到上游写粒度（回环 bench 写端为 16 KiB），缓冲只是块尺寸上限而非实现值，仅在后压/突发形态才可能触发合并。剩余损耗与环形缓冲窗口受限的形态一致（见上一条单流大体积停顿），或为单连接共享的固有代价。验收口径重锚至与 xray-core mux 同轮对照（×90%），rs↔rs 回环损耗作为形状差诊断打印而非验收线。

## 7. 与 xray-core 的行为差异

| 差异 | rs | core | 理由 |
|---|---|---|---|
| 写端流块大小 | 每帧载荷 ≤ 32 KiB | 写端按 8 KiB 切分（`buf.SplitSize`，`common/mux/writer.go`） | 两端解析器都按 ChunkLen（≤ 65535）增量切分、只拒 MetaLen > 512，放大写块对 core 读端互通（`mux_interop` parity 用例以 rs 客户端 32 KiB 块打 core 服务端实测）；帧数降 4×，每帧的编码拷贝、队列跳数与 TLS 记录边界同比例减少。读端语义不变（仍按 ChunkLen 收帧） |
