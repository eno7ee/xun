# 已认证流量违规行为矩阵（post-auth violation matrix）

> 行为对齐目标：xray-core v26.10.17（`xray-core-src/`）

## 1. 范围与边界

- **「认证后」定义**：VLESS 请求头的 UUID 校验通过之后的一切阶段（addon/命令/地址解析、路由、中继）。
- **回落边界**（两侧核实一致）：fallbacks 表只在认证期触发——首块 <18 字节、version 非 0、未知 UUID 三类（core `proxy/vless/encoding/encoding.go:96/:129-131` 让 isfb 穿透；`encoding.go:103-106` 起 addons 之后一律显式 `false` 硬断连）。rs 同构：`xray-vless/src/ingress.rs:135-164` 的首块分类 + `handler/reality/vless.rs` 中 prefetch 后的 decode 失败从不回落。plain VLESS 无回落面（表不存在）。**认证后的任何违规两侧都是 fail-closed 断连，与回落表无关。**
- 不在矩阵内：认证期行为（回落路径另有专篇）、启动期配置拒绝、Spider/伪装面。

## 2. 横切机制（全部表面共用）

| 机制 | rs | core v26.10.17 | 判定 |
|---|---|---|---|
| 错误 teardown | handler `Err` → debug 日志；`WorkerTeardown` guard（`inbound.rs`，accept 边界包裹）保证 handler 退出即传输关闭语义——VLESS 路径显式 `shutdown_on_error`，其余（SOCKS/HTTP/dokodemo 的 pre-relay 错误）延迟补 shutdown；中继期错误经 relay 的 write-half shutdown → FIN。全仓无 SO_LINGER，无主动 RST | `Process` 返回即 `conn.Close()`（`app/proxyman/inbound/worker.go:123-127`）；RST-vs-FIN 为内核产物，非代码约定 | 一致 |
| VLESS 响应头时机 | 路由就绪后写（TCP 在 connect 后、UDP 在 open 后、mux 通道建立后）；dispatch 失败零字节 | `bufferWriter + SetFlushNext`（`inbound.go:609-614`），仅在目标回程首写时 flush；dispatch 失败（`inbound.go:624-630`）零字节 | 一致（mux 时序注记见 §5） |
| 认证窗口 | 60s `HANDSHAKE_TIMEOUT` 整段 wall-clock，超时→Err 断连零字节 | 同为 60s 默认 policy，`inbound.go:279-282` 设置 `:525` 清除 | 一致 |
| 中继空闲 | 300s 共享 timer（入站 relay 内，任一方向活跃即重置），折叠进 `RelayResult` 静默断连 | 入站不设 timer；300s connIdle 挂在出站侧（`freedom.go:381-391`），机制不同可观察行为等价 | 等价 |
| 半关闭 | 方向 EOF → 对端 write half `shutdown()`；错误/空闲路径同样双侧 shutdown | relay 双向复制，单侧 EOF/错误结束进程 | 一致 |
| UDP 关联空闲 | 300s 无数据报 → `Timeout` → Err 断连 | 出站 connIdle 语义 | 一致 |

## 3. 分表面矩阵

判定标记：**=** 一致；**≈** 可观察行为等价（机制/时序不同）；**≠** 分歧（见 §5）。测试列给出行为钉子；「—」表示该行暂无测试。

### 3.1 plain VLESS over TCP

| 违规（认证后） | rs 行为 | core 行为 | 判定 | 测试 |
|---|---|---|---|---|
| 未知命令字节 | `InvalidCommand` → 断连，零字节 | address 空 → `invalid request address` 断连，零字节（`encoding.go:113-127`） | ≈ | `parse_unknown_command_is_invalid_command`；e2e `tcp_dispatch_failure_writes_no_response_then_eof`（session.rs）锁响应头时机 |
| 未知地址族 | `InvalidAddressType` → 断连 | 解析错误被吞（`err == nil` 条件）→ 同路径断连（`encoding.go:119-124`） | ≈ | `parse_unknown_address_family_is_invalid_address_type` |
| 头截断（不完整） | 持续读至完整或 60s 截止；EOF → 断连 | 同（bufferedReader 增量读，deadline 内） | = | `parse_exactly_17_bytes_is_buffer_too_short_not_panic` 等 |
| 头超长 | 16KiB 上限 → 立即断连（`ingress.rs:18-23`） | 无上限，读到 60s 截止 | ≠（时序，§5） | — |
| Vision flow 配 plain 账户（降级防护） | `UnsupportedFlow` → 断连零字节 | `inbound.go:579-589` 断连零字节 | = | `test_resolve_flow_*` |
| dispatch/拨号失败 | 断连零字节 + 显式 shutdown（§4） | `inbound.go:624-630` 断连零字节 | = | `tcp_dispatch_failure_writes_no_response_then_eof` |
| 上游 EOF / RST / 写失败 | relay 折叠 → 双向 shutdown → FIN；已中继字节保留 | relay 错误 → close | ≈ | relay 测试族（`stalled_write_ends_at_idle_deadline` 等） |
| 300s 静默 | 两侧方向超时 → 静默断连 | 出站 connIdle | ≈ | `test_idle_relay_folds_timeout_into_result` 等 |

### 3.2 REALITY → VLESS

| 违规（REALITY 握手+认证后） | rs 行为 | core 行为 | 判定 | 测试 |
|---|---|---|---|---|
| 首块三类回落 | 配置了 fallbacks 才可能：字节回放转发 | 同（isfb 穿透） | = | 回落族（`bad_uuid_first_block_falls_back_byte_identical` 等；全部**认证前**，不计入本矩阵） |
| decode 失败（命令/地址/addons） | 硬断连零字节，不回落（`reality/vless.rs:128-145` 注释） | `encoding.go:103-106` 显式 `false` 硬断连 | = | 本矩阵 §3.1 解析测试 + `silent_reality_vless_handshake_times_out` |
| flow 拒绝（Vision 账户/未知 flow/flow-less TCP） | `UnsupportedFlow` → 断连零字节 | `inbound.go:550-589` 断连 | = | e2e（`vision_account_refuses_flowless_client` 等） |
| REALITY 记录层损坏（解密失败/记录类型错/内侧 fatal alert） | io error → relay 折叠 → FIN（无 close_notify） | reality.Conn 读错误 → Process 错误 → close | ≈ | —（REALITY 传输测试为回环级） |
| REALITY+XHTTP 会话违规 | 每会话 60s 窗口；Vision 拒绝；无回落 demux（HTTP 体不可分类） | 同构（splithttp 入站无回落） | ≈ | xhttp 族状态码测试 |

### 3.3 WebSocket

ws 层的帧违规全部致命（"xray mux discipline"，无逐帧恢复）；违规 io error 杀死 VLESS 会话 → relay 折叠 → teardown。

| 违规 | rs 行为 | core 行为 | 判定 | 测试 |
|---|---|---|---|---|
| 保留操作码（0x3-0x7/0xB-0xF） | 致命 InvalidData | gorilla 永久失败 → 连接死 | = | `reserved_opcode_is_fatal` |
| RSV 位置位 | 致命 | 同 | = | `rsv_bits_set_is_fatal` |
| 客户端帧未掩码 | 致命 | 同 | = | `unmasked_client_frame_is_fatal` |
| 分片规则违规（Binary 中插/孤儿 continuation/超 16MiB） | 致命 | 同 | = | `binary_frame_during_fragmented_message_is_fatal` 等 |
| 控制帧违规（分片控制/>125B） | 致命 | 同 | = | —（同类机制） |
| 服务端 teardown（含认证后违规、超时） | **close frame 1000 + FIN**（§4） | gorilla `connection.go` 无条件 `WriteControl(CloseNormalClosure)` 后 close（gorilla 为上游第三方库，不在 vendored 树，仓内不可逐行核验） | **=** | e2e 当前 NOT-RUN（当前树无 ws interop） |
| 收到客户端 Close 帧 | 回 1000、读侧 EOF | gorilla 默认 handler | ≈ | ping/pong 回环 |
| ping/pong | 请求→pong；无 pong 死亡判定（靠 60s/300s） | 同（无 pong deadman） | = | — |

### 3.4 HTTPUpgrade

无帧面（升级后是裸字节流）。升级头校验（method/path/host/Connection）为**认证前**且无响应关闭（两侧同构：core `httpupgrade/hub.go:62-75`）。认证后行为 = §3.1 全表。

### 3.5 XHTTP（splithttp）

状态码面（HTTP 状态即可观察行为；h1 状态后关连接，h2 仅结束该流——两侧同构）：

| 违规 | rs | core | 判定 | 测试 |
|---|---|---|---|---|
| 错误 path / Host | 404 | 404（`hub.go:97-107`） | = | loopback + e2e（`xhttp_plain_wrong_path_answers_404_like_xray_core`） |
| padding 缺失/越界 | 400（带 CORS/X-Padding 头） | 400（头先写，均携带，`hub.go:142-149`） | = | `core_client_padding_obfs_mode_fails_closed` |
| 不支持的方法 | 405 | 该分支实际不可达（`hub.go:186-193` vs `:400-403`，非 GET 恒入 uplink/stream-one 分支） | ≠（§5） | `status_405_on_unsupported_method` |
| 形状与模式不匹配 | 400 | 400（`hub.go:197-203/:241-245`） | = | shape 测试族 |
| POST 超 scMaxEachPostBytes | 413 | 413（`hub.go:290-294`） | = | — |
| seq 非数字 / Push 失败 | 500 | 500（`hub.go:326-341`） | = | — |
| stream-up reader 冲突 | 409 | 409（`hub.go:212-215`） | = | —（queue 单测覆盖冲突面） |
| **未知会话 POST/GET** | **200 + 按需建会话**（30s 孤儿回收） | **200 + upsertSession 复活**（`hub.go:56-94`） | **=** | `status_200_on_unknown_session_post_creates_session_on_demand` |
| packet-up 体乱序/越界 | 静默重排；越 scMaxBufferedPosts → 该会话 io error 死、其余会话与连接存活 | uploadQueue 同构 | ≈ | queue 单测族 |
| chunked 体损坏（stream-up） | io error → 会话死（200 头已发，无终止块） | 体读错误 → 400/连接死 | ≈ | `chunked_body_truncated_mid_chunk_errors` 等 |
| h2 连接错误（GOAWAY/协议错） | accept 环退出 → 连接关、活动流随死 | Go http2 同构 | ≈ | — |
| hub 连接级空闲 | 无截止（serve_h1/serve_h2 读环无超时） | Go 默认无 ReadTimeout | =（同为无上限，会话级 60s/300s 兜底） | — |

### 3.6 mux（v1.mux.cool）

| 违规（隧道建立后） | rs 行为 | core 行为 | 判定 | 测试 |
|---|---|---|---|---|
| MetaLen>512 / 未知 status / 未知网络 / New 无目标 | 帧循环 Err → `shared.kill()` + writer shutdown → FIN，无 End 帧 | run 循环退出 → done.Close → 全会话中断；End 帧通常来不及 flush（`server.go:363-384`） | ≈（两侧均整条死） | 解析负例族 |
| TCP-target New 撞 UDP-only 闸 | 整条隧道断（无 End） | `server.go:189-193` 隧道死 | = | `udp_only_tunnel_breaks_on_tcp_new` 等 |
| New dispatch 失败 | `shared.sever()` 整条断 | `server.go:264-270` 同 | = | TCP + UDP（`test_udp_dispatch_failure_severs_whole_tunnel`） |
| 未知会话 Keep | 回 End{无错误位}、载荷丢弃、隧道存活 | `server.go:300-312` 同 | = | — |
| 未知会话 End | 静默忽略 | `server.go:326-334` 同 | = | — |
| KeepAlive（0x04） | 静默忽略载荷 | `server.go:158-163` 无回复 | = | — |
| 上游 EOF | End{无错误位}，隧道存活 | `writer.go:122-136` 同 | = | `test_upstream_eof_sends_end_without_error` |
| 上游 RST/读写失败 | End{错误位 0x02}，隧道存活 | `server.go:111-120/:317-321` 同 | = | `test_upstream_reset_sends_end_with_error_bit_and_tunnel_survives` |
| 客户端 End | 上游 shutdown + 回 End{无错误位}（owner-gated） | 同 | = | — |
| 会话空闲 300s | End{无错误位} + 上游关，隧道存活至空 | connIdle 同构 | ≈ | `test_idle_session_is_closed_with_gated_end` |
| 空隧道 60s | writer shutdown → FIN | 60s tick 自关 | ≈ | `test_idle_tunnel_closes_when_no_sessions` |

### 3.7 UDP（VLESS 关联 / XUDP）

| 违规 | rs 行为 | core 行为 | 判定 | 测试 |
|---|---|---|---|---|
| open_udp 失败 | Err → 断连零字节 + shutdown（§4） | dispatch 失败断连 | = | mux UDP dispatch 测试（§3.6） |
| 关联中数据报帧损坏 | u16 前缀帧无解析失败面（不完整即等待）；EOF 干净结束 | `addons.go:171-190` 读错误断连 | ≈ | `parse_datagram` 族 |
| 上行超水印 | 静默丢弃（core 同判） | 写侧静默丢（`addons.go:97-120`） | = | `oversized_uplink_datagram_is_dropped` 等 |
| 关联中 socket 错误 | select! 臂 Err → 关联拆 → FIN | relay 错误 → close | ≈ | —（低值） |
| 300s 静默 | Timeout → FIN | connIdle | ≈ | `association_ends_after_idle_timeout` |

## 4. teardown 语义

认证后错误退出点（decode 失败/超时/flow 拒绝/dispatch 失败）经 `session::shutdown_on_error`（`crates/xray-proxy/src/handler/session.rs:286`）显式 shutdown 再 FIN。裸 TCP 上等价于 drop（FIN）；**WebSocket 上先写 close frame 1000 再 FIN**，对齐 core WebSocket 栈（`websocket/connection.go:88-97`，vendored 树）的无条件 `conn.Close()` 语义——消除「认证后违规可探针」的 wire 分歧。中继期 teardown 经 relay 的 write-half shutdown 写出 close 帧，不变。TLS/REALITY 的 shutdown 实现无 close_notify（分歧见 §5），行为不变。行为钉子：e2e `ws_inbound_post_auth_violation_sends_close_frame`。

统一收口：accept 边界的 `WorkerTeardown` guard（`inbound.rs`，对齐 core worker 对所有协议无条件 `conn.Close` 的形状）把同一关闭语义扩展到全部入站——SOCKS/HTTP/dokodemo 的 pre-relay 错误路径（先写协议应答/dokodemo 静默）未显式 shutdown 时由 guard 延迟补上，ws/httpupgrade 承载时同样以 close frame 1000 收尾而非裸 TCP 关闭。guard 的延迟 shutdown 对已显式 shutdown 的路径（中继引擎、VLESS 错误路径）不重复触发；进程关闭期被中止的任务跳过（OS 关闭仍生效）。行为钉子：`inbound.rs` 的 `worker_teardown_shuts_the_stream_down_when_the_handler_did_not` 与 `worker_teardown_does_not_double_shutdown_after_an_explicit_one`。

## 5. 与 xray-core 的行为差异

1. **405 分支**：rs 对不支持方法回 405 且可达；core 该分支在 `hub.go:186-193` 的方法分派下不可达（非 GET 恒走 uplink/stream-one）。真实 xhttp 客户端只发 GET/POST/OPTIONS，无互通影响；分歧保留。
2. **头长上限**：rs 16KiB 解析期上限立即断；core 无上限读到 60s 截止。两者均零字节 fail-closed，仅时序差异（rs 更快），保留 rs 侧上限（内存防线）。
3. **h1 4xx 后连接复用**：rs 状态响应后关连接；Go net/http 语义可 keep-alive。探针可见度低，未对齐。
4. **TLS/REALITY teardown 无 close_notify**：core `tls.Conn.Close()` 发 close_notify（Vision 抑制场景除外），rs 两侧实现均直接 FIN。加密面改动成本高于探针价值，列为后续可选项。
5. **mux 响应头时序**：rs 认证后立即写 mux `00 00`；core 缓冲至首个下游写。客户端不阻塞等待响应头，互通由 `mux_interop` 用例覆盖（验证矩阵层 7），不改。
6. **CORS/X-Padding 头在 4xx 的字节级细节**：写入顺序两侧同构（core `hub.go:109-127` 先写头再校验），未做逐字节探针；404 早退路径两侧均无头。

## 6. 测试覆盖

- 不计入本矩阵的覆盖：全部回落族测试（认证前）、升级头校验（认证前）、启动期拒绝组合当前 NOT-RUN。
- 暂无测试（低值）：h2 GOAWAY teardown、409 hub 级、UDP 关联中 socket 错误、控制帧违规。
