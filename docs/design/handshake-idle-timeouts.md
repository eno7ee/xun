# 握手与空闲超时体系设计

> 行为对齐目标：xray-core v26.10.17；超时数值依据 vendored 源（`xray-core-src/features/policy/policy.go:128-131`）

## 1. 设计覆盖面

本设计覆盖四类时限需求（落点见 §4）：①入站认证前握手整段上限；②已建立连接的中继空闲（主 relay 与两条回落 relay）；③mux 服务端会话空闲；④出站建立（拨号+传输层升级）整段上限。

既有且不在本设计范围内的时限：REALITY TLS 层首记录 10s / Finished 5s、REALITY 客户端握手内部 30s、空 mux 隧道 60s idle monitor、UDP 路由 300s 空闲、api 面 5s 头超时——取舍详见 §2 非目标。

## 2. 目标与非目标

**目标**:①认证前握手阶段有整段 wall-clock 上限;②已建立连接的中继(主 relay **与两条回落 relay**)有空闲上限;③mux 服务端会话有空闲上限;④出站建立(拨号+传输层升级)有整段上限。

**非目标**:`policy` 配置面(常量硬编码,配置化另行设计);REALITY TLS 层既有超时(首记录 10s / Finished 5s,`xray-reality/src/server_handshake.rs`)与 REALITY 客户端握手内部 30s(保留不动);accept 热旋与连接数上限(独立设计);UDP 路由 300s 空闲已有;SOCKS UDP associate 控制连接与 VLESS UDP 关联均不对单次读取设限，后者由 `relay_vless_udp` 对整个关联施加双向共享的 `CONN_IDLE` 空闲预算；api 面已有 5s 头超时(`xray-proxy/src/api.rs`),非缺口。

## 3. 常量

| 常量 | 值 | 语义 | core 对照 |
|---|---|---|---|
| `HANDSHAKE_TIMEOUT` | **60s** | 入站认证前握手整段 wall-clock | vendored core 默认 **60s**(`policy.go:130`),注释明言对齐 nginx `client_header_timeout`、"so that this value will not indicate server identity"——**超时值本身是防指纹面**;ws hub 另有 `HandshakeTimeout` 4s(`hub.go:35`),非 policy 口径 |
| `CONN_IDLE` | 300s | 中继空闲上限 | policy `ConnectionIdle: 300s`(`policy.go:131`) |
| `OUTBOUND_ESTABLISH_TIMEOUT` | 30s | 出站建立整段 | 与 `direct.rs` 先例对齐,提升为共享常量 |

语义口径:**整段 wall-clock,不看字节进度**——与 core 一致(VLESS/SOCKS/HTTP 入站均为握手前一次 `SetReadDeadline`,成功后清除:`inbound.go:282,315,527`、`socks/server.go:106,145`、`http/server.go:112,136`)。空闲口径见 §4 的中继空闲语义。

握手超时取值理由:与 core 完全一致,防指纹,慢客户端零误伤;代价是 slowloris 每连接占用窗口 60s,由连接数上限另治。

## 4. 落点

### 入站握手(HANDSHAKE_TIMEOUT 整段)

- **plain VLESS**:`handle` 中包 `timeout(HANDSHAKE_TIMEOUT, accept_request(..))`(覆盖首块+分片头部);
- **REALITY 入站**:对 `accept_request`(`handler/reality/vless.rs`)同上。与预读的交互:预读 10s 超时得**空块,继续正常 VLESS 解码路径,不走回落**(实现注释:"keeps a silent client on the normal decoder path")——预读只是探测,不代表回落已发生。故总预算:fallbacks 未配置时为 HANDSHAKE;配置时为 10s 预读加 HANDSHAKE,两段独立计时(预读窗的 10s 与握手窗的 60s 各自计时,合计上限 70s);
- **SOCKS5**:`handle_connection` 内对 greeting+request 两阶段包一个 deadline(整体一段,分片读语义不变);
- **HTTP**:通过 hyper 的 `header_read_timeout` 对请求头设置同值;
- **ws/httpupgrade**:`server.rs::apply_inbound_upgrade` 内对两个 `accept` 包同值(注意落点在 `server.rs`,不在 handler 内部函数);
- 错误归类:采用 `ProxyError::Timeout`(对齐 `direct.rs` 先例,避免与 `Connection` 的风格分裂),最终断连。core 在解码阶段的读错误——含超时——由 `DecodeRequestHeader` 显式返回 `false`(encoding.go:74/:89/:105/:110),**不走回落,直接断连**;首块读取超时同样在 `inbound.go:288-290` 直接断连。rs 的超时断连与 core 语义一致,无分歧。core 的回落仅发生在首块 <18 字节、版本非 0、坏 UUID 三种情形。

### 中继空闲(300s)

- 主 relay:`handler/traffic.rs` 的主 relay 以 `relay_with_config(.., idle=CONN_IDLE)` 施加;
- **两条回落 relay 纳入覆盖**:REALITY 预认证回落镜像(`fallback.rs` 的 `copy_bidirectional`)与 VLESS fallbacks 分流 relay(`handler/reality/fallback_demux.rs`)施加同一 idle——core 在 fallbacks relay 上明确有 connIdle(`inbound.go:416` + `UpdateActivity :491,501`),且这是未认证流量的主要驻留面;
- **空闲语义(对齐 core 共享 timer)**:per-direction 形态的 `RelayConfig::idle_timeout` 是**每方向独立**的 read 超时(`xray-transport/src/relay.rs`,upload/download 各自包 timeout,任一方向静默即整条收尾);core 的 connIdle 是**单 timer、双向 `UpdateActivity`**(`freedom.go:169,205,229`),任一方向活跃即重置。per-direction 语义下,长轮询/流式下载中上行静默的连接会在 300s 被杀,core 存活。rs 的 idle 为「共享最近活跃时间戳,两方向读推进均重置」,与 core 无可观测分歧。测试断言注意:idle 超时被折叠进 `RelayResult.completed=false/error`,不返回 Err。

### mux 服务端会话空闲(300s)

`mux_inbound.rs` `relay_session` 的 `select!` 增加 idle 分支:共享「最近活跃」时间戳,`rx.recv()` 与 `remote.read()` 任一有进展即重置;到点收尾。收尾走 `is_session_owner` 门控路径发 End(上游 EOF 分支未门控,不可照抄;差异见实现注释)。与 core 对照:core 的 `common/mux` 无 per-session timer,内层连接 idle 由出站 handler 的 timer 作用于每个内层 relay——rs 无内层 relay 层,等价物即本分支。空隧道的 60s idle_monitor(`IDLE_CLOSE_INTERVAL`)保留,两者互补。

### 出站建立(30s 整段;**不含 VLESS 响应头**)

- 建立窗为拨号加传输层升级(ws/hu 的 101 应答);**响应头明确排除**:`send_vless_request` 只写不读,响应头由 relay 下行侧的 `VlessResponseLayer` 惰性消费(`handler/vless_outbound.rs` 注释明言"waiting for it here would deadlock against servers that defer the response")——把响应头包进建立窗会重新引入该死锁,对 core 服务端(惰性响应)必死;
- `handler/vless_outbound.rs`:拨号 + ws/hu connect 包 30s;
- `handler/reality/outbound.rs`:拨号包 30s;REALITY 客户端握手自身另有内部 30s 上限,故 REALITY 出站的建立总预算为 30s + 30s,外层包裹只约束拨号段;
- `handler/direct.rs` 保持 30s。出站拨号点统一引用 `handler/timeouts.rs` 的 `OUTBOUND_ESTABLISH_TIMEOUT`;`xray-reality/src/handshake.rs` 另有 REALITY 客户端握手内部上限(30s),`xray-reality/src/fallback.rs` 的 `DEFAULT_CONNECT_TIMEOUT`(10s)只服务回落转发拨号。传输层不出站拨号(`tcp.rs` 只做监听与流包装),故无第二套拨号上限。

## 5. 可测性

入站五个落点沿用 `spawn_with_idle` 注入先例:各 `handle_connection`/`handle_vless_over_reality` 均为私有函数,加 `Duration` 参数可行;ws/hu 的包裹点在 `server.rs::apply_inbound_upgrade`,同样以参数注入。**出站例外**:`TcpStream::connect` 硬写在 `connect_with_command` 内,`TransportDialer` enum 不可注入——需要拨号 seam(把 dial 抽为 `impl Fn`/trait 参数)才能 mock「永 Pending connect」;无 seam 时该用例只能对真实不可路由地址运行(`#[ignore]`)。拨号 seam 同时为将来 mock 出站铺路。

## 6. 行为钉子(测试)

- 入站握手:`crates/xray-proxy/src/handler/socks.rs`、`http.rs`、`vless.rs`、`reality.rs`——各入站静默握手在 `HANDSHAKE_TIMEOUT` 内关闭且进程存活;`crates/xray-proxy/src/server.rs`——ws/httpupgrade 升级头同值上限。
- 中继空闲:`crates/xray-transport/src/relay.rs`——空闲中继收尾折叠进 `RelayResult`(`completed=false`/`error`,非 `Err`)、单方向静默不误杀活跃方向;`crates/xray-reality/src/fallback.rs`——回落镜像 relay 空闲收尾与活跃方向重置。
- mux 会话空闲:`crates/xray-proxy/src/handler/mux_inbound.rs`——静默会话门控 End 收尾、活跃会话不受影响、空隧道 idle monitor。
- 出站建立:`crates/xray-proxy/src/handler/vless_outbound.rs`、`reality/outbound.rs`、`direct.rs`——30s 建立上限(响应头不在窗内)。
- 复现:`cargo test -p xray-proxy -p xray-transport -p xray-reality`。

## 7. 行为影响与风险

- 空闲连接(含单向静默的长轮询)由 60s/300s 上限主动关闭;与 core 一致,无兼容性分歧。
- mux idle 分支为 `relay_session` 的 `select!` 增加常驻 timer,活跃路径成本为 O(1) 时间戳写入。
