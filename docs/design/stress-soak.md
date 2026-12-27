# 10k 并发压测 + soak 长跑


## 1. 背景与目标

压测回答负载下的稳定性问题：句柄是否泄漏、内存是否随连接数受控、shared idle timer 在真实负载下是否稳定。

- stress_10k_connections：10k 并发 TCP 连接全开、采样往返、RSS/fd 快照、释放后 fd 回落校验。
- soak_long_run：churn 与长连接混合长跑、UDP 会话轮换、平台期 RSS 增长界、CONN_IDLE 静默断开观察。
- fault_load：故障负载四场景 + 撤载回收（慢对端、上游断连、DNS 故障、fd 压力），同属 `stress_soak.rs`。

非目标：REALITY 握手吞吐与 XHTTP；CI 自动门禁（用例 manual only，阈值判定人工执行）。

## 2. 范围与阈值

- **压测面选 SOCKS 入站**：隔离路由、调度与 relay 热路径，不引入 REALITY 握手变量；路由规则指向 roundRobin balancer，覆盖 balancer 选择路径。
- **平台**：RSS、fd 和线程数从 `/proc/<pid>/` 读取。独立长稳入口在非 Linux 平台报错。
- **万连接压测**：RSS 增长不超过 700,000 KiB，释放后 fd 不超过基线加 200。
- **混合负载**：轮换正常连接、半关闭、握手中断和恢复探测，同时轮换 UDP 会话。释放后每 100 毫秒检查一次 fd，须在 15 秒内连续三次不超过基线加 2。
- **空闲超时**：`SOAK_SECS` 至少为 60，达到 330 时，在连接轮换期间同时观察真实的 300 秒空闲超时。静默组须在最后一次回显后的 295 至 325 秒内收到 EOF，活跃组必须保持可用。较短的测试不覆盖真实超时。

在 Linux 上按验证目标选择入口。下列命令都不推送，也不签发发布回执。时长指负载窗口，不含编译、启动和资源回收。

| 入口 | 验证内容 |
|---|---|
| `scripts/verify.sh --profile=quick` | 虚拟时钟下的中继超时边界和长稳判定反例 |
| `scripts/verify.sh --profile=soak` | 75 秒混合负载，检查长连接、短连接、UDP、内存与资源回收 |
| `scripts/verify.sh --profile=soak-release` | 330 秒发布档负载，含真实空闲断开与活跃连接保活 |

需要观察缓慢的资源增长时，直接指定 `SOAK_SECS`，例如运行 600 秒：

```sh
SOAK_SECS=600 CARGO_ENCODED_RUSTFLAGS="" cargo nextest run --locked --release -p xray-bin --test stress_soak -E 'test(=soak_long_run)' --run-ignored only --no-capture --no-tests=fail
```

## 3. UDP 出站端口共享约束（bind 与 bind_reuse）

`xray_transport::udp::UdpSocket::bind` 不设 `SO_REUSEADDR`。依据：Linux 允许两个都带 reuse 的 UDP socket 绑定同一端口；高并发 UDP 关联下，每个关联各持一块 ephemeral 端口（freedom 出站 connected socket、SOCKS relay socket），复用开启时分配器可把同一端口发给两个活跃 socket——它们又连接同一对端，回包落进哪个 socket 由内核决定，即跨关联串包。200 并发以下碰撞概率低，常规 UDP 测试难暴露。xray-core 出站走 Go `net.DialUDP`，默认不设 `SO_REUSEADDR`，内核分配器跳过占用端口，不存在此形态。

构造函数拆分：

- `bind`（无 reuse）：freedom 出站与 SOCKS relay 使用，与 core 出站一致；
- `bind_reuse`（保留 reuse）：fixed-port 监听使用（dokodemo UDP listener）；
- 透明代理路径（`udp_transparent.rs`）有自己的 socket 设置，不受影响。

单测锁定：占用端口的无 reuse bind 必须失败，reuse bind 必须成功（Linux/Windows/macOS 判定一致）。

## 4. 行为钉子（测试）

- `crates/xray-bin/tests/stress_soak.rs`：`stress_10k_connections` 与 `soak_long_run`（manual only，按 §2 阈值判定）；`fault_load` 同在该文件。
- `crates/xray-transport/src/udp.rs` 单测：`bind` / `bind_reuse` 语义。
- 同一组测试共用回环端口。运行全部压力用例时使用 `cargo test --locked --release -p xray-bin --test stress_soak -- --ignored --nocapture --test-threads=1`，不要并行启动多个档位。
