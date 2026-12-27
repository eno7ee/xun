# 生命周期契约与进程级验证：信号、排空与就绪


## 1. 背景与现状

- 停机入口为 `ProxyServer::run_until_signal`：等待信号后进入停机序列（bin 侧为唯一调用方）。设计动机：早先入口单等 `tokio::signal::ctrl_c()`，Linux SIGTERM 未捕获走默认处置直接终止，优雅停机路径未接通。
- 每次启动独立跟踪中继任务。`stop()` 等价于 `stop_with_grace(0)`，不等待业务自然结束，但会在返回前取消并回收本轮中继。
- listener 使用 `listener_shutdown` 广播，入站排空与强制停机使用 `drain`/`force` 取消令牌；API 使用独立 `api_cancel`，在排空决定之后关闭并撤销已接入连接——排空期 `/readyz` 保持可探。
- 沿用既有机制：SharedIdleTimer 空闲预算；unix socket shutdown unlink；stats API 的 `api.listen` 显式配置、缺省关闭惯例。
- 就绪语义由 `/readyz` 承载（Running=200、Stopping=503，排空全程可探）。

## 2. 契约

### 2.1 信号表

| 信号 | 行为 |
|---|---|
| SIGINT / SIGTERM（第 1 次） | 进入 `Stopping`：关闭全部入站 listener（停止接收新连接），活动连接进入排空窗口 |
| SIGINT / SIGTERM（第 2 次） | **立即强制退出**：跳过排空，按 §2.4 退出码 |
| SIGHUP | 默认忽略并记录警告；`run --reload-on-hup` 在独立线程构建路由快照，成功后切换，失败保留旧规则 |
| Windows | 控制台 Ctrl+C 等价 SIGINT；其余信号尽力而为 |

### 2.2 停机序列

1. `Running → Stopping`（`ServerState` 单点迁移，边集见 `crates/xray-proxy/src/server.rs` 的 `transition`；不存在独立的 ready 标志，`/readyz` 直接读状态，二者无法背离）；
2. 从通知监听器关闭起，监听器退出、中继排空和 API 收尾共用同一个截止时间。TCP 停止接收新连接，Unix socket 删除路径，dokodemo-door UDP 取消阻塞的投递并停止所属会话，释放监听端口；排空开始后 H2 服务端不再接受新流，已有流可继续运行；
3. 在剩余时间内等待本轮 `TaskTracker` 跟踪的中继结束。第二次信号也能中断监听器退出阶段的等待；
4. 排空期限（默认 15s，见 §3）到达或第 2 次信号截断时，记录仍活跃的连接数 `shutdown>>>forced_closes`（仅 HTTP/JSON 面），取消本轮中继并等待任务回收；
5. **排空决定后**关闭 API 监听，取消并回收已接入的 API 连接，刷新日志；
6. 退出：干净排空时退出码为 0；期限强制或第 2 次信号时为专用码 2（bin 侧 `process::exit(2)`；本轮任务已完成取消回收）。

### 2.3 就绪语义

- **ready = 全部入站 bind/listen 成功**；任一绑定失败维持既有 fail-fast 启动失败，并在发布 runtime 前同步释放已绑定的 listener、清理 unix socket，状态回滚为 `Stopped`。
- `/readyz`（挂 `api.listen`，不新增端口）：200 = ready；503 = Stopping（排空全程可探）。**豁免 Bearer 鉴权**（健康探测无法携带凭据、监听本地、回答为布尔量）。api 缺省关闭时 `/readyz` 不可用，部署文档以端口探测替代。`GET /status` 暴露同一状态的只读快照（`state`/`ready`/`draining` 与连接、已结算流量统计，受同一 Bearer 鉴权）；`xun status` 经配置查询回环 `api.listen`。
- 进程存活即 liveness，不单独提供端点（区分进程存活与服务就绪，二者即可）。

### 2.4 退出码矩阵

| 场景 | 退出码 |
|---|---|
| 正常运行 → 干净排空退出 | 0 |
| 排空期限到达强制断开 | 2 |
| 第 2 次信号强制退出 | 2 |
| 配置/监听失败启动退出 | 1（anyhow 错误路径，既有行为） |

## 3. 决策点

| # | 事项 | 决策 |
|---|---|---|
| 1 | 排空期限默认值与配置键 | 15s；rs 扩展键 `shutdownGracePeriod`（顶层 Config，秒，u64），0 = 立即强制 |
| 2 | 强制退出码 | 2 |
| 3 | 第 2 次信号退出码 | 2；如运维侧依赖 143/130 再改 |
| 4 | SIGHUP | 不触发排空；进入停机流程后不再发布路由快照 |
| 5 | `/readyz` 承载 | `api.listen` 复用，豁免 Bearer，缺省随 api 关闭 |
| 6 | 日志隐私 | 属故障阶段日志范围；排空/强制断开的日志按阶段枚举输出 |
| 7 | 强制断开计数 | `shutdown>>>forced_closes`，仅 HTTP/JSON 面（不进 gRPC StatsService，避免破 core parity） |

## 4. 验收与复现

进程级矩阵：`crates/xray-bin/tests/shutdown_signals.rs` 与 `crates/xray-bin/tests/xhttp_shutdown.rs`（真实子进程 + `libc::kill` 信号驱动）。

- 空闲 TCP：SIGINT / SIGTERM 均干净退出 0，SOCKS 端口释放；
- 活动 TCP（SOCKS CONNECT 挂住）：排空期 `/readyz`=503 stopping、期限到达退出 2、端口释放；
- 第 2 次信号：跳过剩余预算（30s 预算下 5s 内退出）退出 2；
- `shutdownGracePeriod: 0`：立即强制退出 2；
- TLS XHTTP stream-one H2：空闲 pooled client 不耗尽排空预算；排空期拒绝新流且已有流继续，流结束后干净退出 0；
- 强制断开计数与退出码映射：进程内单测（真实 SOCKS 中继挂住驱动 Forced）。

覆盖边界：UDP 会话 / mux 隧道形态的排空断言依赖真实网络环境的长跑（归 soak）；Windows 仅 Ctrl+C 尽力而为，无进程级矩阵。

## 5. 非目标与范围控制

- 不承诺既有连接/会话的无损迁移；
- 不动态替换监听器、出站、DNS 或管理接口，不做远程管理、多实例协调；
- 不改协议与回落行为；观测面（api/tracing）失效不改变代理路径；
- systemd/容器集成属部署面；本文只定义进程级契约。

## 6. 已决事项

- 排空期限配置键挂载位置：**顶层 Config**（无 per-listener 需求）；
- 强制断开计数的 stats 面：**仅 HTTP/JSON**（wire 兼容约束）；
- Windows 信号语义：**仅 Ctrl+C（tokio `ctrl_c`）**，其余信号不支持（unix 信号结构 `#[cfg(unix)]` 门控）。
