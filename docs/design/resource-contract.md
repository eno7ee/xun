# 资源上限契约与故障负载


## 1. 资源契约

契约项按「值与机制 | 代码位置 | 评估」列出。评估三态:**完好**(有上限/预算,行为契约明确)、**现状保留**(如实记录,暂不动)、**缺口**(进入 §2 治理)。

### 1.1 连接与缓冲

| 契约项 | 值与机制 | 代码位置 | 评估 |
|---|---|---|---|
| 中继缓冲 | 32 KiB（`RelayConfig` 默认）；N_bulk=4,000 停读三循环的每连接 loaded 增量由用例实测 | `xray-transport/src/relay.rs:24`；`stress_soak bulk_4k_three_cycles` | 完好 |
| 每连接内存 | 每连接 dhat 堆增量（handshake + VLESS + prime + 1 KiB probe 协议口径），数值由运行产生不写死 | 复现：`cargo test --release -p xray-bin --features dhat-heap --test memory_profile -- --ignored --nocapture`（`crates/xray-bin/tests/memory_profile.rs`） | 完好 |
| mux 队列 | 上行与会话队列按字节预算各设静态上界；chunk 数 × 单帧上限 | `mux_inbound.rs`（`UPLINK_QUEUE_CHUNKS`）、`mux_common.rs`（`SESSION_QUEUE_CHUNKS`） | 完好 |
| UDP socket 缓冲 | 接收/发送请求各设方向预算；请求值由内核可能翻倍，实际占用随流量动态变化。每个关联的 socket 数按路径计：隧道路径 1 个，SOCKS 路径 2 个（中继加 freedom） | `xray-transport/src/udp.rs`（`RECV_BUFFER_SIZE` / `SEND_BUFFER_SIZE`）；`udp_kernel_mem`、`xudp_interop xudp_registry_capacity_1024` | 完好 |
| UDP 用户态接收缓冲 | 接收缓冲按容量预留、分配时不清零，未初始化容量直接交给 socket 读，只有实际收到的字节成为已初始化前缀。中继路径每关联每方向一份；SOCKS 与 dokodemo-door 入口每条监听循环一份，DNS UDP 上游泵每关联一份。单缓冲常驻上界 `MAX_UDP_PAYLOAD`（65535 B），64 KiB 级清零只发生在缓冲首次被写满的页 | `udp_datagram.rs`（`relay_vless_udp`、`run_routed_udp`、`FlowReader`）、`xudp.rs`（`FlowReader`）、`dokodemo.rs`、`socks.rs`、`dns_outbound.rs`；钉子 `udp_datagram::tests::{uplink_frames_reuse_one_scratch_allocation, downlink_datagrams_append_without_growing_the_buffer}` | 完好 |
| fd 模型 | 每 accepted 连接 1 fd + 中继上游 1 fd；UDP 会话各 1 socket；回收靠连接关闭，OS ulimit 兜底 | `server.rs` accept 路径 | 完好 |

### 1.2 超时与空闲

| 契约项 | 值与机制 | 代码位置 | 评估 |
|---|---|---|---|
| 入站预认证握手 | 60s，覆盖全部入站入口；core `SessionDefault` Handshake = 60s（注释声明对齐 nginx `client_header_timeout`） | `handler/timeouts.rs:13`；core `features/policy/policy.go:130` | 完好 |
| 标准 TLS 终结握手 | 10s（60s 预算内对 TLS 握手段的细分） | `handler/tls.rs:26` | 完好（rs 内部细分） |
| 上游建连 | 30s 单一 wall-clock 预算：TCP dial + ws/httpupgrade upgrade；REALITY 出站裸 connect 在此预算内，REALITY 握手另有内部超时；VLESS 响应头刻意排除（防延迟响应死锁） | `handler/timeouts.rs:23`；`vless_outbound.rs:401`；`reality/outbound.rs:469` | 完好 |
| 中继空闲 | 300s，`SharedIdleTimer` 空闲组共享预算（静默组整体拆除）；relay、mux、UDP 会话表、回落中继共用 | `relay.rs:72`（`CONN_IDLE`） | 完好（core ConnectionIdle = 300s） |
| mux 空闲 | `session_idle` 默认 = `CONN_IDLE` 300s | `mux_inbound.rs:80` | 完好 |
| UDP 会话表清扫 | 30s sweep tick；会话闲置 300s 淘汰 | `socks.rs:36`、`dokodemo.rs:424` | 完好（容量上限候选见 §2.2） |
| xudp 上游复用 | 60s 闲置过期 + expire-sweeper；条目上限 1,024，到顶先回收 Expiring，仍无则拒绝新关联；会话结束或隧道消亡即转 Expiring | `xudp_registry.rs`（`XUDP_ENTRY_LIMIT`）；`xudp_interop xudp_registry_capacity_1024` | 完好 |
| xudp 下行泵热路径 | 泵在启动时解析一次挂载路由并持有上游句柄，每包只读路由上的活跃原子位与时间戳，不再逐包取注册表锁或克隆路由；条目离开 Active 后泵继续排空并丢弃直到被替换或 abort | `mux_udp.rs`（`relay_xudp_downlink`）、`xudp_registry.rs`（`XudpRoute::is_active`） | 完好 |

### 1.3 容量与解析上限

| 契约项 | 值与机制 | 代码位置 | 评估 |
|---|---|---|---|
| mux 每隧道会话数 | 128 上限 | `handler/mux_outbound.rs:42`（`MAX_SESSIONS_PER_TUNNEL`） | 完好 |
| 嗅探预算 | 200ms + 32 KiB，永不失败 | `sniff.rs:42,46` | 完好 |
| HTTP head | 16 KiB + 单一 wall-clock deadline；控制面 api head 另 8 KiB | `http.rs:39`；`api.rs:44` | 完好 |
| ws 帧载荷 / 早数据 | 16 MiB / 64 KiB | `websocket.rs:38,42` | 完好 |
| TLS 记录明文 | 16384（协议常量） | `xray-tls/src/crypto_record.rs:15` | 完好 |
| per-inbound 连接数 | `maxConnections` 可配；默认不限（core 默认亦不限） | `server.rs:763`（`admit_connection`） | 现状保留（§2.3） |

### 1.4 回落限流（令牌桶）

| 契约项 | 值与机制 | 代码位置 | 评估 |
|---|---|---|---|
| 回落限流 | `FallbackLimit { bytesPerSec, burstBytesPerSec, afterBytes }` 上/下行独立；桶满起步（capacity = max(burst, rate)）；`afterBytes` 豁免跨越阈值的整读；默认 0 = 不节流。配置面 `limitFallbackUpload/Download`，与 core REALITY ServerConfig 字段对齐 | `xray-reality/src/fallback.rs:27,54`；`config/stream.rs:767` | 完好 |

### 1.5 DNS 缓存

| 契约项 | 值与机制 | 代码位置 | 评估 |
|---|---|---|---|
| 缓存结构与语义 | resolver 级单缓存 `HashMap<String, CacheRow>`，每行按族位掩码存 `{ips, valid_until}`；命中返回剩余 TTL 秒数（core 语义）；`disableCache` 直通 | `dns.rs`（`CacheEntry` / `cache_get_ttl` / `cache_put`） | 语义完好 |
| 生命周期 | 300s 周期清扫（`spawn_sweeper`；`disableCache` 或无 nameserver 时不启动）剔除过期条目并按需收缩：缓存清空且峰值 ≥512 时整表重建为空；缩水幅度同时超过绝对阈值 10240 与峰值的 65% 时按存活条目重建（三常量镜像 core `cache_controller.go`） | `dns.rs`（`CACHE_*` 常量、`sweep_cache`）；钉子 `dns/tests.rs` 的 `sweep_drops_expired_and_keeps_valid_entries`、`sweep_rebuilds_an_emptied_map_from_a_large_peak`、`sweep_rebuilds_a_shrunken_map_to_released_capacity` | 完好（机制对齐 core；设计记录见 §2.1） |
| 条目上限 | 唯一名条目数设硬上限；插入新域名且已达上限时淘汰一个驻留条目，插入路径保持 O(1) | `dns.rs`（`CACHE_ENTRY_LIMIT`、`cache_put`）；钉子 `dns/tests.rs` 的 `cache_stays_within_the_entry_limit_under_unique_name_flood` | 完好 |

## 2. 缺口界定与治理设计

### 2.1 DNS 缓存周期清理与收缩（治理设计）

- **治理前缺口**：缓存条目只在「同 key 命中且已过期」时被删除；高基数域名（扫描、随机子域）长跑下过期条目累积不回收，内存无界增长。
- **core 对照**（`xray-core-src/app/dns/cache_controller.go`）：core 同样**没有条目上限**，但有两条内存治理机制——300s 周期清理任务（`task.Periodic`，Interval 300s）+ 高水位收缩（峰值 ≥ `minSizeForEmptyRebuild` 512 时清理后整表重建；从峰值回落超过 `shrinkAbsoluteThreshold` 10240 且超过峰值的 `shrinkRatioThreshold` 0.65 时迁移重建）。
- **结构差异声明**：core 是 per-nameserver CacheController，rs 是 resolver 级单缓存。治理方向是**对齐机制、沿用常量**，不复制结构。重建迁移上，core 后台分批迁移（Go map 特性），rs 单次持锁 drain 至新表，代价以存活条目数为界——语义等价。
- **治理方案**：`DnsResolver` 挂一个 sweeper 任务（server 启动时 spawn，`spawn_sweeper` 单任务守卫，模式对齐 xudp expire-sweeper）：每 300s 清扫过期条目；清扫后按上述三常量执行收缩（≥512 空表重建 / >10240 且 >65% 峰值迁移重建）。`disableCache` 或无 nameserver 时不启动任务。收缩判定逻辑提为纯函数以便单测（常量沿用 core，硬编码不进配置面）。
- **条目上限**：resolver 级缓存设唯一名条目硬上限，值由 64 MiB 峰值预算与单条分配上界推导；插入新 key 且已达上限时淘汰一个驻留条目，不做 LRU 顺序，插入路径保持 O(1)。这是与 core 的有意差异：core 无条目上限，只靠周期清扫与收缩回收；本实现保留两者并另加可预算硬界。淘汰对象不承诺最旧或最冷，极高空基数下命中率让位于内存上界。
- **行为影响**：仅内存生命周期；解析结果与协议可见语义不变。回归测试：`crates/xray-proxy/src/dns/tests.rs` 锁定过期清扫保留有效条目与峰值记账、空表重建与右置重建两分支判定（含阈值边界）、`disableCache` 不启动任务、清扫与并发查询的锁粒度、唯一名洪泛不越过条目上限；server 启动路径接线（`start_inbounds`）。

### 2.2 候选：UDP 会话表条目容量上限（不治理）

`UdpSessionTable` 为无界 HashMap，靠闲置 300s + 30s sweep 回收。无条目上限，但 fd 有 OS ulimit 兜底（超限走 accept/bind 失败路径，limit 日志类别可见），core 侧亦未找到对等条目上限。加容量上限属于发明新语义（拒绝策略未定义），无证据缺口——**现状保留，不动**。

### 2.3 候选：per-inbound maxConnections 默认不限（不治理）

core policy 默认同样 0 = 不限，对照无差异；配置面已存在，且有 listener-limit 日志类别。默认值变更属于行为变更且无证据支撑——**现状保留，不动**。

## 3. 故障负载设计

### 3.1 场景与注入方式

`stress_soak.rs` 的第三个 manual 用例 `fault_load`（`#[ignore]`，Linux-only，与 10k/soak 用例并列，复用 common 的 spawn/echo/snapshot 设施）。四场景 + 撤载，全部在 e2e 层注入，不新增进程内钩子；可观测信号为结构化日志（`stage`/`error_class` 字段）与进程级采样（RSS/fds）。行为钉子：`crates/xray-bin/tests/stress_soak.rs`。

| 场景 | 注入方式 | 预期可观测行为 |
|---|---|---|
| 慢对端 | N 连接各推 1 MiB，客户端读少量字节后停滞 | 连接滞留为内核 socket 缓冲积压，用户态 RSS 有界；无任务/fd 泄漏 |
| 上游断连 | 运行中终止 echo 上游进程 | 存量连接迅速 EOF 关闭；日志出现 relay/dial 阶段故障记录；上游重启后新连接恢复 |
| DNS 故障 | nameserver 指向不可达 loopback 端口；域名目标 × `domainStrategy` 依赖解析 | 故障期间失败连接带 dns 阶段 dns-fail 日志；IP 字面量对照组不受影响；以可达 nameserver 重启后解析恢复 |
| fd 压力 | 低 nofile（如 128）spawn（`prlimit` 包裹，不新增 crate 依赖） | 建连触及上限：进程存活、失败可观测（limit 类别日志）、无 panic |
| 撤载回收 | 全场景结束后统一撤载窗（≥ 15s + 空闲预算） | fds 回基线 ±200（对齐既有 `FD_RELEASE_TOLERANCE` 口径）、RSS 回基线 + 预算 |

fd 并发参数按同时存活连接设计——fd 用量取决于同时存活连接而非累计连接数。EMFILE 时 accept 环以退避重试（非瞬态错误走 error! + backoff），进程持续存活、失败可观测。

### 3.2 预注册判据

判据在运行前冻结，实跑不再回调（未达标记录失败原因）。

| 场景 | 负载参数 | 运行判据 | 撤载判据 |
|---|---|---|---|
| 慢对端 | 500 conn × 1 MiB，读 64 KiB 后停滞 60s | RSS 增量 ≤ 基线 + 100 MiB（宽松泄漏上界）；fds 稳定无增长 | fds→基线±200；RSS ≤ 基线 + 100 MiB 且 ≤ 场景 loaded 水位 + 5 MiB（释放后不增长） |
| 上游断连 | ~50 存量连接 + 杀上游 | 受影响连接 ≤5s 内全部关闭；故障日志 ≥1 条 | 上游恢复后 100 建连全部成功 |
| DNS 故障 | 域名目标 20 并发 × `ForceIP` 出站（死 nameserver，解析失败即闭、不回落系统解析器）+ IP 字面量对照组 50 | 域名目标 100% 失败且单次尝试 ≤10s（失败延迟不得依赖系统解析器回落）；dns 阶段日志 ≥1 条；IP 对照组 100% 成功 | 可达 nameserver 重启后域名目标 50 建连 100% 成功 |
| fd 压力 | nofile=128，建连 200（按同时存活连接） | 进程存活；limit 类别日志 ≥1 条；无 panic | 撤载后 fd 占用回到上限内 |

各场景 60–90s，总计约 6 分钟。判据口径：RSS/fds 取 `/proc` 快照（复用现有 `Snapshot`），日志断言按 `stage`/`error_class` 字段。

慢对端撤载判据：释放后 RSS 不得高于 loaded 水位 + 5 MiB（真泄漏会继续增长），绝对上界为基线 + 100 MiB；释放后 fds 归零。32 KiB relay 缓冲带来的每连接常驻增量由 `memory_profile` 实测。

DNS 故障场景判据：域名目标 20 并发，IP 对照组 50，恢复建连 50；`domainStrategy` 为 ForceIP，解析失败即闭；单次尝试 ≤ 10s，故障期延迟不依赖系统解析器回落。

### 3.3 运行与覆盖边界

- 运行结果不进文档，由命令在验证时产生（环境、时长、RSS/fds 观测随运行输出）。
- 未覆盖组合：`fault_load` 用 SOCKS 直连拓扑，REALITY 链路故障路径的单连接注入 e2e 当前 NOT-RUN，不在负载场景重复。
- 场景若暴露真实缺陷（如 accept 环 EMFILE 退出、断连连接滞留），作为发现单独评估是否纳入治理，不在本用例内顺手修。

## 4. 非目标与范围控制

- policy 配置面（超时/上限可配化）维持非目标：现值 hardcoded 且对齐 core 默认，无证据缺口不动。
- 不加 per-nameserver 缓存结构；DNS 条目上限固定为 resolver 级单一硬界（§2.1）。
- UDP 会话表与 maxConnections 默认值不动（§2.2/2.3）。
- 长跑与故障负载不替代协议互通测试；balancer 综合场景不单列。
- 不新增观测出口或指标后端：复用结构化日志（`stage`/`error_class`）与 `/proc` 采样。

## 5. 设计决策

| # | 事项 | 决策 | 理由 |
|---|---|---|---|
| 1 | DNS 缓存治理 | 对齐 core 的 300s 周期清扫与 512/10240/0.65 高水位收缩；resolver 级实现；另加条目硬上限与到顶淘汰；`disableCache` 不启动任务 | 内存上界可预算，同时保留 core 的回收语义 |
| 2 | UDP 会话表容量 | 现状保留，不治理 | 闲置回收已闭环，core 无对等上限 |
| 3 | maxConnections 默认值 | 现状保留，不治理 | 与 core 默认一致 |
| 4 | 负载形态 | manual 用例 `fault_load`（Linux/`#[ignore]`），四场景 + 撤载，e2e 层注入 | 不新增进程内钩子 |
| 5 | 判据 | 按 §3.2 于运行前冻结；未达标记录失败原因，不回调判据 | 判据先于运行确定 |
| 6 | 契约固化 | §1 各值（60s/10s/30s/300s/128/200ms/16KiB/8KiB/32KiB/16MiB/64KiB/16384 等）为当前契约值，无行为变更 | 契约面稳定 |
