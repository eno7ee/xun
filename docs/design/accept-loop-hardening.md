# accept 循环热旋与入站连接数上限

## 1. 背景与动机

accept 循环对 `server.accept()` 的错误若不加节流，持久性错误——最典型的是 fd 耗尽的 `EMFILE`/`ENFILE`——每次调用都立即失败，循环退化为满速热旋：单核 CPU 打满（错误路径零 await，accept 分支永远立即就绪）、`error!` 日志洪泛、进程整体降级但排障信号被噪声淹没。tokio 的 `TcpListener::accept()` 内部经 readiness 处理 `WouldBlock`，能浮出来的都是真实 OS 错误（accept 本体在 `crates/xray-transport/src/tcp.rs`，io 错误一律映射为 `TransportError::AcceptFailed`）。

触发窗口不人为构造：连接数无上限 + slowloris 60 s 握手占用正是到达 EMFILE 的自然路径——热旋恰恰在系统最脆弱的时刻触发。此外 Linux 下对端在完成三次握手后、accept 前重置会产生瞬时 `ECONNABORTED`，高频场景下也不应逐条全速重试。注：shutdown 分支与 accept 分支同处 `select!`，tokio 默认随机分支轮询，关闭信号不会被永久饿死；热旋的危害是 CPU 与日志，不是失去关停能力。

连接数上限是 **rs 自有加固**，xray-core 无对应配置（core 依赖 OS fd limit 与 policy 超时兜底，触顶即 EMFILE）。上限的语义与默认值在此披露为 rs 扩展，不宣称 core 对齐。

## 2. 目标与非目标

**目标**:

1. 任何 accept 错误序列下,accept 循环的唤醒速率有界(热旋消除),且成功后恢复立即 accept;
2. 单入站可配置并发连接上限;超限连接被立即关闭,存量连接不受影响,计数严格归账(不漂移);
3. 关停语义不变( shutdown 分支照常优先生效)。

**非目标**:全局(跨入站)连接总额——单入站上限已覆盖实际攻击面,全局额度引入跨入站耦合,留待真实需求出现再议;协议层变更(拒绝发生在协议认知之前,对所有入站协议一视同仁);核心对齐论证(core 无此机制,见 §1)。

## 3. 方案

### 3.1 accept 错误退避(状态机式,非 select 分支)

**关键实现约束**:退避 sleep **不能**与 accept 同处一个 `select!`——持久错误下 accept 分支永远立即就绪,每轮循环都抢先完成,sleep 分支永远等不到到期就被丢弃,热旋原样保留。正确形态是把错误后的等待做成独立阶段:

```text
loop:
  select! { shutdown => break,
            result = accept() =>
              Ok(..)  => backoff.reset(); 受控接纳(连接数上限)
              Err(e)  => if transient(e) { rate_limited_log(e); continue }
                         else { log_with_backoff(backoff.enter_backoff(e));
                                select! { shutdown => break,
                                         _ = sleep(backoff.delay) => {} }
                                backoff.advance() } }
```

要点:

- 错误后的退避等待**只**与 shutdown 并列 `select!`,不 poll accept——退避阶段内 readiness 事件不会被消费,退避到期后统一处理;
- 成功即 `reset()` 回起始值;
- **错误分级**:`ConnectionAborted`/`Interrupted`(Linux `ECONNABORTED`/`EINTR`,accept 队列内对端重置,高频但不持久)走立即重试加限频日志(每监听器每秒至多一条,附聚合计数)以防日志洪泛;其余错误(含 `EMFILE` 类资源耗尽)走指数退避;
- 退避参数:起始 100 ms,逐次 ×2,封顶 5 s(封顶时每秒 0.2 次唤醒);瞬时错误不限流重试的代价是每次一个 syscall,由对端到达率决定上界,不构成 CPU 热旋。

落地形态:退避状态提取为纯小结构(`AcceptBackoff`,持有当前延迟,`on_error/on_success/advance` 方法),对 `spawn_accept_loop` 直接使用真实 listener——**不引入 accept 注入 trait**(与本仓风格冲突且原生 AFIT 不可 dyn);状态机单测覆盖热旋消除与清零语义(见 §4)。

### 3.2 单入站连接数上限

**配置面**:`settings.maxConnections`(正整数,缺省/`null` = 不设限)。解析落在 `crates/xray-proxy/src/compile.rs` 的 `parse_max_connections`(编译期校验,`server.rs` 经编译产物 `CompiledInbound.max_connections` 消费),失败启动报错并带 inbound tag,校验正整数。

**作用域**:单入站(per-inbound listener)。理由:攻击按入站到达,单入站闸门已把故障隔离在受害入站;全局额度会把一个入站的流量尖峰转嫁给其他入站的合法连接。

**计数**:进程级 `connections_active` 由所有入站共享,不用于判定单个入站的额度。`spawn_accept_loop` 每次调用自建一个 `active_gate`,由循环与连接任务共享:

```text
per-accept(闸门计数 active_gate,每入站私有):
  total.fetch_add(1)                  # connections_total 前移至此:凡被 listener
                                      # accept 的连接(含超限拒绝)都计入
  prev = active_gate.fetch_add(1)
  if prev >= limit
    active_gate.fetch_sub(1)
    drop socket                       # 不写任何字节,协议无关
    warn(listener_limit)
    continue
  connections_active.fetch_add(1)
  spawn connection task               # 移交 AdmittedConnection
```

`connections_total` 含超限拒绝。通过闸门后、任务启动前即计入 `connections_active`，包括等待调度与 upgrade 握手的连接。`AdmittedConnection` 析构时归还两项活跃计数，即使任务尚未被轮询便取消也会归还。

**拒绝行为**:直接 drop(常规 FIN 关闭)。不写任何响应字节——此时协议身份未知,写字节对所有协议都是错的;客户端视角与今天的过载拒绝(连接建立后立即关闭)一致。

**参数贯通**:`spawn_accept_loop` 新增 `max_connections: Option<u64>` 参数,调用点从编译产物(`CompiledInbound.max_connections`)取值;7 参不触发 `too_many_arguments`(clippy 默认阈值 7 为“超过才触发”;仓库先例 8-10 参),无需 `#[allow]`。

**边界披露**:连接数上限不是 EMFILE 的解——fd 耗尽时 accept 本身失败,闸门走不到;它的价值是在 fd 触顶**之前**由运维显式划定受控上限。

### 3.3 与握手超时的合流及默认值的含义

**配置了上限后**,单入站最坏占用为 `maxConnections × 握手窗 60 s`(`HANDSHAKE_TIMEOUT`)加建立后空闲 300 s(共享 timer 空闲预算)——slowloris 从「无界占用」变为「有界占用」:连接数上限管**并发预算**,空闲 timer 管**单连接寿命**。

**默认不设限**的取舍:设默认上限会在升级后静默改变存量部署行为(高水位中继可能合法超过任意拍脑袋值);上限是运维显式选择防御姿态的开关,不是 rs 替运维拍的决定。但默认路径的真实风险必须点破:EMFILE 是**进程级** fd 耗尽,多入站与出站拨号共享 fd 预算——受害入站触顶后,存量连接但凡需要新建出站 socket 也会失败,并可拖累其他入站乃至 API listener。退避机制保证的是降级过程**有界可观测**(退避 + 限频日志,进程不死、可关停),而非业务无损。要慢速攻击有界,请配置 `maxConnections`。

## 4. 行为钉子(测试)

注入策略:**不引入 accept 注入 trait**。可测核心是退避状态机(纯逻辑)与上限闸门(真实 loopback listener),分层覆盖:

- `crates/xray-proxy/src/server.rs`(单测):`AcceptBackoff` 延迟序列恰为 100ms 起逐次翻倍至 5s 封顶、成功后清零回 100ms、瞬时错误分类(`ConnectionAborted`/`Interrupted` 归立即重试档,其余归退避档);退避阶段的 `select!(sleep, shutdown)` 用 tokio `test-util` 的 `start_paused` 做 mock time(xray-proxy dev-dependencies 为 tokio 追加 `test-util` feature;workspace `full` 不含它)——挂起的退避阶段内 shutdown 及时胜出且瞬时完成,不依赖真实墙钟;正常路径冒烟(真实 listener + 并发客户端,accept 循环照常服务)。
- 同文件集成单测:真实 loopback listener 上限 2,3 个客户端并发,**恰好一个读到 EOF、两个存活**(不假定 accept 顺序);关闭一个存量连接后,轮询等待计数回落、新拨号成功;混合建立/关闭后 `active_gate` 归零,`connections_total` 单调递增且**含超限拒绝**,与进程级 `connections_active` 各自归账互不串扰。(测试窗口秒级,`HANDSHAKE_TIMEOUT` 60 s 不构成干扰。)
- `crates/xray-proxy/src/compile.rs`(单测):`maxConnections` 合法值/0/负数/字符串各路径,缺省为 None。

## 5. 行为对照

| 场景 | rs | xray-core |
| --- | --- | --- |
| accept 持久错误 | 指数退避,封顶 5 s | core 无同构层(fallback 层各自处理) |
| accept 瞬时错误(ECONNABORTED/EINTR) | 立即重试 + 限频日志 | 同左(core 各层亦逐条处理) |
| fd 耗尽(EMFILE) | 退避降级,进程不死、可关停 | 同左(受 OS limit 支配) |
| 并发超限 | 超限立即关闭 | **无对应配置,rs 自有语义** |

并发超限一行是 rs 自有加固,不参与 core 对齐论证;`active_gate`(含 upgrade 握手窗)与进程级 `connections_active`(进入连接任务后未关闭)的口径差异在此披露。
