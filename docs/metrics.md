# 关键功能指标与验收判据

> 本文档只写验收阈值、测量口径与复现命令。实测数值不写入文档：由下列命令在验证时产生，历史见 git。

## 1. 性能验收（双后端同轮对照）

判定方式：同一 XUN 客户端分别打 XUN 服务端与 xray-core 服务端，同轮测量、取多轮中位；禁止跨轮比较。

| 指标 | 验收线 | 测量口径 |
|------|--------|----------|
| 连接建立延迟 | < 50 ms | TCP + REALITY 握手 + VLESS 请求/响应 + 16 字节 echo 往返（prime），200 样本，取 p50 |
| 单连接吞吐 | > 1 Gbps | 64 MiB 各向 echo（上行 + 下行） |
| 每连接内存增量（1000 连接保持后） | < 64 KiB/连接（1000 连接合计 < 62.5 MiB） | 服务端进程 RSS 相对进程基线的增量 ÷ 连接数，不含运行时基线 |
| 服务端吞吐 CPU | ≤ xray-core × 1.25 | `/proc/<pid>/stat` 的 utime+stime 差分，归一为 s/GiB，同轮配对 |

四条线均由 `perf_baseline.rs` 的 `assert_acceptance` 断言强制：任一条不满足即测试失败。另随对照表打印报告型握手速率窗口（5 s，primes/s 与服务端 s/1k，不作判定）。同一断言组另含握手 p95 < 50 ms 的 B 类病理上界（§9.1）：只拦复杂度级回退，不作性能验收线。

内存一行的口径是**每连接增量**（服务端进程 RSS 相对进程基线的增量 ÷ 连接数），不是 1000 连接的总量;总量口径会把 1000 这个用例规模写进验收线，换一个规模就要改线。

```bash
cargo test --release -p xray-bin --test perf_baseline -- --ignored --nocapture --test-threads=1
```

口径说明：

- 吞吐受宿主噪声主导，判定以同轮配对差值为准，不做单轮结论；断言命中时先复跑一次确认是宿主噪声还是回退。
- 性能用例按下方命令**逐个二进制、单个测试串行**运行（`--test-threads=1`）：同一二进制内的两个吞吐用例会争抢 CPU、互相扰动，验收线在宿主噪声下会误报。
- 内存只比较每连接增量：xray-core 的总增量含 Go 运行时基线，不可直比。
- 建连场景的 CPU 归一为 s/1k 连接；xray-core 侧将 VLESS 响应头与回落 target 拷贝耦合，纯响应口径对 xray-core 不可测，因此连接建立统一以 prime 往返计。
- 默认构建使用目标平台的基线指令集。在本机对比 CPU 专项优化时可显式设置 `RUSTFLAGS="-C target-cpu=native"`，该产物不用于跨机器分发。

## 2. 资源与稳定性

10k 并发建连保持、soak 长跑 RSS 平台期稳定、故障负载下撤载恢复。另有报告型 `load_latency_decay` 用例（50 并发 echo 60 s，采样延迟 p50/p95/p99 与首末 10 s 吞吐衰减，无验收线，基线采集），已接入 `scripts/verify.sh` 的 `run_perf` 档（只要求跑通并打印）：

```bash
cargo test --release -p xray-bin --test stress_soak -- --ignored --nocapture
cargo test --release -p xray-bin --test stress_soak load_latency_decay -- --ignored --nocapture
```

## 3. 传输复用吞吐

| 指标 | 验收线 | 测量口径 |
|------|--------|----------|
| mux.cool 复用吞吐 | ≥ 全 xray-core mux 基线 × 90%（同轮对照） | 50 并发流共享单隧道 |
| WebSocket / HTTPUpgrade | 10 MiB ≥ 1 Gbps | `transport_perf.rs`：rs client ↔ rs server、plain VLESS（`security=none`，REALITY 不能叠加于 ws/httpupgrade），10 MiB 往返聚合（上行+下行）速率，`ws_throughput_10mib` / `httpupgrade_throughput_10mib` 双断言 |
| XHTTP | 10 MiB 同轮与 xray-core 对照 | — |

```bash
cargo test --release -p xray-bin --test mux_interop -- --ignored --nocapture --test-threads=1
cargo test --release -p xray-bin --test xhttp_interop -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test transport_perf -- --ignored --nocapture --test-threads=1
```

## 4. geo 路由决策（真实资产）

判定方式：真实 v2ray 资产（`geosite.dat` / `geoip.dat`，`GEO_ASSET_DIR` 可覆盖，另需 xray-core 二进制做对照）下的 route() 决策成本与 rs↔xray-core 决策一致性；用例 `#[ignore]` 手动运行。

| 指标 | 验收线 | 测量口径 |
|------|--------|----------|
| route() domain / ip 决策 | 各 < 50 µs（防退化阈值，断言强制；非性能验收门。设计目标 domain 0.5 µs / ip 0.2 µs 仅打印不判定） | `geosite:cn` / `geosite:category-ads-all` / `geoip:cn` 真实规则集上每决策均值（多轮），同轮打印无规则基线 |
| rs↔core 路由决策一致性 | 按 kind 分层采样探针两引擎决策零分歧 | 真实资产采样条目经 SOCKS 双引擎探针对照 |
| build 峰值 RSS 增量 / connect p50 开销 | < 30 MB / 相对自身无规则基线 < 20%（设计目标，report-only 打印不作断言） | build 前后 ru_maxrss 差；rs 与 core 同轮 connect p50/p90 |

```bash
cargo test --release -p xray-bin --test geo_real_assets perf_route_decisions_real_geo -- --ignored --nocapture
cargo test --release -p xray-bin --test geo_real_assets real_geo_routing_matches_xray_core -- --ignored --nocapture
```

## 5. Vision 直通拷贝数据路径

生产主流量路径（TLS-in-Reality 触发 Vision 直通切换）的验收：同 `perf_baseline.rs` 口径，内层 TLS 1.3 会话经 SOCKS → VLESS+REALITY(vision) 隧道，rs 服务端日志断言直通切换确已发生（`[VISION] direct copy engaged`）；验收线同 §1（prime p50 < 50 ms、吞吐 > 1 Gbps、服务端 CPU ≤ core × 1.25），外加半双工 64 KiB 内容逐字节一致性断言。入口为 `vision_direct_perf.rs`：内层 TLS 1.3 客户端与 echo 服务端均在测试进程内（`xray-tls` 栈），rs 客户端分别对 rs 服务端与 pinned xray-core 服务端同轮对照；prime 定义为新开 SOCKS 连接→内层 TLS 建连→16 字节 echo 往返，200 样本取 p50/p95；吞吐为 64 MiB 各向 echo 的聚合速率，服务端 CPU 按 `/proc/<pid>/stat` 差分归一为 s/GiB。无 pinned xray-core 时 CPU 对照行记 SKIP，只跑 XUN 侧并对其余三线断言。

```bash
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test vision_direct_perf -- --ignored --nocapture --test-threads=1
```

## 6. UDP 转发性能（udp_perf.rs，报告型）

SOCKS UDP ASSOCIATE → VLESS+REALITY → freedom → UDP echo 链路的同轮对照：20000×1200 B 批量包（滑动窗口 + 序号丢失核算）与 2000 次串行 ping-pong RTT。无验收线，基线采集；与 xray-core 同轮对照输出 pps 与 RTT p50。

```bash
cargo test --release -p xray-bin --test udp_perf -- --ignored --nocapture --test-threads=1
```

## 7. DNS 解析性能（dns_perf.rs，报告型）

经 rs DNS 劫持路径（`dns` outbound，resolver 级缓存）的本地 fake-upstream 测量：200 个独立域名冷查 p50（缓存未命中，一次上游往返）与单域名 5000 次热查 p50（缓存命中），上游查询数断言（miss 恰 M 次、hit 零新增）。

```bash
cargo test --release -p xray-bin --test dns_perf -- --ignored --nocapture
```

## 8. 协议兼容性验收

回归底线：`cargo nextest run --workspace` 全绿，`cargo clippy --workspace --all-targets` 零新增告警。

## 9. 资源指标合同

### 9.1 判定分层

资源指标按四种层级判定，任何新增指标必须落在其中一层：

| 层 | 阈值形态 | 判定位置 | 适用对象 |
|----|----------|----------|----------|
| G 硬门禁 | 整数或计数，与环境无关 | CI 或手动用例断言 | fd、线程、唤醒、分配块、静态容量、队列上界、退出码、撤载后 fd |
| R 同位比率 | 同轮、同机、同客户端、同负载的比值或差值 | 同轮配对用例 | 服务端 CPU、吞吐、mux 吞吐 |
| P 报告 | 只打印，不判定 | 报告型用例 | RSS 分解、启动峰值/就绪、pps、单项 µs、任务/定时器/系统调用 |
| B 病理上界 | 绝对墙钟，且比设计目标宽 ≥10 倍 | 防退化用例 | 只捕获复杂度级错误，不算资源门禁 |

墙钟、带宽、RSS 绝对值不得作为资源硬门禁。进程内字节硬门禁只使用分配器无关的存活分配字节与块数；跨进程内存只作报告或同轮差值。

§1 的四条同轮验收线是既有基线验收，不属于本节的资源门禁；其内存线只在声明过的宿主与构建上作基线对比。

### 9.2 参考部署包络

阈值由下列预算参数推导。参数是合同的输入，不由实测值反推。

| 参数 | 含义 | 参考值 |
|------|------|--------|
| M | 进程可用内存上限 | 1 GiB |
| R_k | 内核套接字缓冲预留 | 256 MiB |
| P | 进程预算 = M − R_k | 768 MiB |
| B0 | 进程地板（runtime、监听、基础分配） | 16 MiB |
| G | geo 资产稳态上限 | 64 MiB |
| S | 分配器与瞬时松弛 | 64 MiB |
| N_idle | 目标空闲长连接 | 10,000 |
| N_bulk | 目标满缓冲连接 | 4,000 |
| N_udp | 目标 UDP 关联 | 1,024 |
| vCPU | 目标核数 | 2 |

```
A        = P − B0 − G − S
C_idle   = A / N_idle        # 向下取 8 KiB 的倍数
C_bulk   = A / N_bulk        # 向下取 16 KiB 的倍数
K_cap    = R_k / N_udp
CPU_idle = N_idle × c_idle
CPU_conn = (conn/s) × c_conn
CPU_xfer = (GiB/s) × s_per_gib
PEAK_cap = B0 + G + S
```

参考包络推出：`A = 624 MiB`，`C_idle = 56 KiB/连接`，`C_bulk = 144 KiB/连接`，`K_cap = 256 KiB/关联`，`PEAK_cap = 144 MiB`。这四项是分场景占用：同时取满 N_idle、N_bulk、N_udp 的需求超出任何单机预算时，必须降低其中一项后再判定。

### 9.3 指标表

阶段：P0 冷启动、P1 空闲、P2 建连突发、P3 稳态传输、P4 并发峰值、P5 故障/恢复、P6 优雅撤载。

| 指标 | 单位 | 定义与归一 | 命令 | 判定 | 阈值与推导 | 归属模块 |
|------|------|------------|------|------|------------|----------|
| P0 启动就绪时间 | ms | spawn 到首个端口可连，多轮取中位 | `startup_perf startup_readiness_and_peak_rss`、启动采样片段（§9.6） | P，同机基线 ≤2× | 无绝对线（仅报告中位）；基线为同一构建无 geo 启动 | xray-bin/runtime |
| P0 启动峰值 RSS | KiB | 进程 `VmHWM` 或 `ru_maxrss`，相对进程地板 | `startup_perf startup_readiness_and_peak_rss`、启动采样片段（§9.6）、`stress_soak stress_10k_connections` 的 base 快照 | P；B ≤2×PEAK_cap=288 MiB | PEAK_cap 为设计目标，2 倍界（288 MiB）只拦复杂度级错误，由 `startup_perf` 断言强制；router build 的 `ru_maxrss` 增量是另一个对象，不并入本行 | server + matcher |
| P1 每连接常驻增量 | KiB/conn | `(VmRSS_hold − VmRSS_base)/N`，N 连接、每连接 1 KiB 往返 | `perf_baseline`、`stress_soak` | P，对照 C_idle/C_bulk | 空闲 ≤C_idle；满缓冲 ≤C_bulk | handler + relay/reality |
| P1 每连接存活堆字节 | byte/conn | dhat live 增量/连接 | `memory_profile`（`--features dhat-heap`） | G ≤208 KiB | 服务端固定分配上界 168 KiB + 测试进程内客户端 40 KiB；约 12% 余量吸收客户端小改动 | xray-reality/proxy |
| P1 每连接分配块数 | blocks/conn | dhat live block 增量/连接 | `memory_profile` | G ≤40 | 服务端固定块（relay、transport、vision、握手状态）约 20 + 测试进程内客户端 ≤20 | 同上 |
| P1 空闲唤醒 | csw/(1k conn·60 s) | `voluntary+nonvoluntary_ctxt_switches` 差分，10k 连接静默 60 s | `stress_soak stress_10k_connections` | G ≤2，即 10k 规模 60 s ≤20 次 | 空闲不得靠轮询或每连接定时器推进；全局 ticker 的常量开销不计入每连接 | runtime/handler |
| P1 空闲 CPU | ticks/(1k conn·60 s) | utime+stime 差分，10k 连接静默 60 s | `stress_soak stress_10k_connections` | G ≤1% 单核，10k 规模 60 s ≤60 ticks | `CPU_idle`；参考包络下即 10k×60 s ≤0.6 s | runtime |
| P1 内核探活 | probes/(conn·30 s) | TCP keepalive 探测 | `ss -o` 或抓包；工具缺失记 n/a | P，≤1/30 s | keepalive time 30 s、interval 30 s | xray-transport/tcp |
| P2 建连 CPU | s/1k | 1000 次 prime 往返的服务端 CPU | `perf_baseline` | R ≤core×1.25 | `CPU_conn`；同轮配对。另同组断言 handshake p95 < 50 ms（B 类病理上界，见 §1） | reality/vless |
| P3 每字节 CPU | s/GiB | 服务端 CPU ÷ 双向 GiB | `perf_baseline` | R ≤core×1.25 | `CPU_xfer`；同轮配对 | relay/reality/crypto |
| P3 TLS 记录成本 | µs/record | 8×16 KiB 记录解密/加密 | `reality_bench --quick` | P，同轮比率 | 无绝对线 | xray-reality |
| P3 PQ 混合握手成本 | µs/op | ML-KEM-768 keygen/encaps/decaps 与 X25519 keygen/ECDH 对照（默认 ClientHello 协商 X25519MLKEM768 时的握手原语成本） | `crypto_bench -- mlkem768 --quick`、`crypto_bench -- x25519 --quick` | P | 无绝对线；仅报告型打印，不进硬门禁 | xray-tls/xray-crypto |
| P3 mux 帧编解码 | µs/frame | 单帧编解码；无专用 bench 记 n/a | 无专用 bench | P | 无绝对线 | mux_* |
| P3 mux 吞吐 | Gbps | 单隧道 50 并发流 | `mux_interop` | R ≥core×90% | 同轮配对 | mux_* |
| P3 UDP 包成本 | pkt/s、µs RTT | 20000×1200 B；2000 次 ping-pong | `udp_perf` | P | 无绝对线 | udp_datagram/xudp |
| P3 DNS 查询成本 | ms/query | 200 冷查、5000 热查 | `dns_perf` | P | 无绝对线 | dns |
| P3 路由决策成本 | µs/decision | 100 domain、100 ip | `geo_real_assets perf_route_decisions_real_geo` | B <50 µs | 设计目标 0.5/0.2 µs 的 100 倍，仅防复杂度回退 | matcher/router |
| P4 fd 占用 | fd/conn | `(fds_peak−fds_base)/N` | `/proc/<pid>/fd` | G =2（TCP）；UDP 关联另计 2 | 每条 TCP 中继一入一出 | server/transport |
| P4 线程数 | count | `Threads` | `/proc/<pid>/status` | G = workers+1 | 运行时固定，不随连接增长 | runtime |
| P4 UDP 内核缓冲 | KiB/方向 | 每个方向的 socket 请求常量；每个关联的 socket 数按路径计；`ss -m` 的 `rb`/`tb` 作内核记账值报告 | 静态断言 + `udp_kernel_mem`、`xudp_interop xudp_registry_capacity_1024` | G 每个方向的请求 ≤K_cap/2，即 128 KiB；N_udp 合计按关联 socket 数计；内核记账值与吞吐 P | 内核把请求值翻倍，记账值按双倍报告；隧道路径每个关联 1 个 socket，SOCKS 路径 2 个（中继加 freedom），所以同为 1,024 关联时 SOCKS 路径的请求预算是隧道路径的 2 倍 | xray-transport/udp |
| P4 中继缓冲容量 | KiB/(连接·方向) | 拷贝缓冲容量常量 × 方向数；N_bulk 规模停读三循环的 loaded 增量 | 静态断言 + `memory_profile`、`stress_soak bulk_4k_three_cycles` | G ≤C_bulk/2；N_bulk 规模 loaded 增量 ≤N_bulk×C_bulk | 两方向同时写满不得越过 C_bulk；跨轮只允许第一轮后的平台增长 | xray-transport/relay |
| P4 mux 队列上界 | MiB/队列 | `chunks × max chunk` 的单个上行或会话队列；停读时每会话 loaded 增量 | 静态断言 + `mux_interop mux_uplink_high_water_under_reader_stall` | G ≤1；停读增量 ≤会话数×（上行队列+会话队列+中继缓冲），含 25% 松弛 | 上行队列与会话队列各自 ≤1 MiB；mux 吞吐另受 §3 同轮 90% 约束 | mux_* |
| P4 DNS 缓存上限 | 条目 | 唯一名条目数上限 | `dns/tests.rs` 洪泛单测 | G 条目数 ≤64 MiB / 单条分配上界 | 由峰值预算反推条目上限 | dns |
| P4 DNS 缓存峰值 | KiB | 条目达到上限后的 `VmRSS` 与 `VmHWM` 相对进程地板 | `dns_perf dns_unique_name_flood_peak_rss` | B ≤128 MiB；每条目字节 P | 64 MiB 峰值预算 + 64 MiB 分配器松弛 | dns |
| P4 XUDP 注册表 | 条目 | 唯一 Global ID 条目数；到顶先回收 Expiring | `xudp_registry` 单测 + `xudp_interop xudp_registry_capacity_1024` | G ≤1,024；无可回收条目时拒绝新关联；每个条目 1 个上游 socket | N_udp=1,024；拒绝以 End error 告知客户端；隧道消亡即转 Expiring | xudp_registry |
| P5 撤载后 fd | count | 撤载后 ≤base+tol | `stress_soak`、`fault_load` | G | 10k 规模 tol ≤200 | server |
| P5 撤载后 RSS 回退 | KiB | released − loaded watermark | `stress_soak`、`fault_load`、`release_reuse_cycle` | R ≤loaded+5 MiB | 同轮差值，不用绝对 RSS；每轮撤载后不得高于本轮 loaded；跨轮水位只报告 | handler/分配器 |
| P5 平台期增长 | KiB/周期 | 预热后 RSS 后 1/3 均值 − 前 1/3 均值 | `soak_long_run` | R ≤max(50 MiB, 5%) | 有效样本不足 30 个时不通过 | 全部 |
| P5 持续增长 | KiB | 暂停短连接轮换时采集三轮 RSS 低水位 | `soak_metrics::evaluate` | 两段各增长至少 256 KiB、累计至少 2 MiB，且平台期增长至少 256 KiB 时不通过 | 三轮采样都在静默组退出后时，另检查退出后的平台期；每万轮变化按整轮负载折算，仅作报告 | 全部 |
| P5 故障路径延迟 | ms | 死上游、死 DNS 的失败耗时 | `fault_load` | P | 无绝对线；只记录可观察失败 | dispatcher/dns |
| P6 优雅退出 | exit code | SIGINT、SIGTERM、drain、二次信号 | `shutdown_signals` | G =0/2 | 契约即退出码 | server |
| 系统调用 | calls/连接 | `strace -f -c -p` 差分 | `strace`；缺失记 n/a | P | 无绝对线 | 全部 |
| 任务数 | tasks/连接 | TaskTracker 活动计数；无进程外读取通道时 n/a | 运行时计数；缺失记 n/a | P | 无绝对线 | runtime |
| 定时器数 | timers/连接 | 运行时定时器计数；无读取通道时 n/a | 运行时计数；缺失记 n/a | P | 无绝对线 | runtime |

### 9.4 报告型指标的同轮约束

报告型数值必须连同构建、主机指纹与同轮参考负载一起输出。参考负载取固定输入（如固定大小哈希）在同一轮的前后各一次；单轮差异小于参考负载的极差时不作结论。

资源改动无法在同轮构造新旧配置时，改动的非退化判定用同机连续多轮中位数，并只作为改动验收，不作为常设资源门禁：

- 吞吐与 pps 取 3 轮中位数，后轮不得低于前轮的 80%，且不得连续两轮低于该界。
- RTT 取 p95，后轮不得超过前轮的 1.2 倍。
- 静态容量改动若同时触发既有同轮 R 线，以该 R 线为准。

低于上述界视为改动回退，恢复原值；不得用增大缓冲换取吞吐。

### 9.5 缺失资产与缺失工具

- geo 资产或 pinned `xray-core-bin/xray` 缺失：对应用例记 skipped，不判 pass。
- `strace`、`tcpdump`、采样 profiler 缺失：对应报告项记 n/a，不阻断 G 层。
- 任务/定时器无读取通道：记 n/a，不设门禁。

### 9.6 复现命令

启动采样片段：以目标配置启动进程，轮询监听端口记录就绪时刻，随后读取峰值与稳态：

```bash
./target/release/xun -c <config> run & pid=$!
# 轮询 <listen-port> 直到可连，记 t_ready
grep -E 'VmHWM|VmRSS|RssAnon|RssFile|Threads' /proc/$pid/status
```

其余用例：

```bash
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test perf_baseline -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test stress_soak stress_10k_connections -- --ignored --nocapture --test-threads=1
scripts/verify.sh --profile=soak-release
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test stress_soak fault_load -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test stress_soak release_reuse_cycle -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test stress_soak bulk_4k_three_cycles -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test mux_interop mux_uplink_high_water_under_reader_stall -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test udp_kernel_mem -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test xudp_interop xudp_registry_capacity_1024 -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --features dhat-heap --test memory_profile -- --ignored --nocapture --test-threads=1
# 调用点归因（仅剖析，不作门禁）：
CARGO_ENCODED_RUSTFLAGS="" cargo test --profile=profiling -p xray-bin --features dhat-heap --test memory_profile -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test udp_perf -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test dns_perf -- --ignored --nocapture
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test dns_perf dns_unique_name_flood_peak_rss -- --ignored --nocapture
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test mux_interop mux_50_streams_parity_with_xray_core -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test mux_interop rs_mux_loopback_50_streams -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test geo_real_assets perf_route_decisions_real_geo -- --ignored --nocapture
CARGO_ENCODED_RUSTFLAGS="" cargo bench -p xray-reality --bench reality_bench -- "REALITY Record" --quick
CARGO_ENCODED_RUSTFLAGS="" cargo bench -p xray-crypto --bench crypto_bench -- mlkem768 --quick
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test vision_direct_perf -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test transport_perf -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test startup_perf -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test stress_soak load_latency_decay -- --ignored --nocapture --test-threads=1
CARGO_ENCODED_RUSTFLAGS="" cargo test --release -p xray-bin --test xhttp_interop xhttp_throughput_10mib -- --exact --ignored --nocapture --test-threads=1
# 2 核口径（同一命令、同一断言，仅限核复现参考部署包络的 vCPU=2）：
CARGO_ENCODED_RUSTFLAGS="" taskset -c 0,1 cargo test --release -p xray-bin --test perf_baseline -- --ignored --nocapture --test-threads=1
```

门禁使用 `CARGO_ENCODED_RUSTFLAGS=""` 排除本机额外编译选项，不与启用特定 CPU 优化的结果混比。

`scripts/verify.sh --profile=perf` 运行上面这组带判定的用例；缺 pinned 二进制或 geo 资产时该层记 skipped，不记 pass。
