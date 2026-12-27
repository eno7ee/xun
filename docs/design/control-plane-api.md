# 控制面 API(stats)设计

> 行为对齐目标:xray-core(对照源:`app/stats/command/command.proto`、`app/dispatcher/default.go`、`app/proxyman/{inbound,outbound}`)。
> gRPC(StatsService) 兼容层为独立设计;两面同端口共存。

## 1. 背景

rs 无任何 stats/管理接口。目标:多用户流量计数、在线连接、按 tag 计数,经本地 HTTP 接口暴露;计数器语义与命名对齐 xray-core,为 gRPC 兼容层留 1:1 映射。

## 2. xray-core 语义对照

- **计数器命名**:`user>>>EMAIL>>>traffic>>>uplink|downlink`(`app/dispatcher/default.go` L164-201)、`user>>>EMAIL>>>online`(在线 gauge)、`inbound>>>TAG>>>traffic>>>uplink|downlink`、`outbound>>>TAG>>>traffic>>>uplink|downlink`(proxyman)。
- **StatsService 方法**:`GetStats(name, reset)`、`QueryStats(pattern, reset)`(正则过滤,空表示全部)、`GetStatsOnline`、`GetSysStats`、`GetStatsOnlineIpList`、`GetAllOnlineUsers`(`app/stats/command/command.proto` L86-91)。
- **reset 语义**:读后清零。

## 3. rs 设计与决策

- **接口形态**:HTTP/1.1 JSON,自研小服务(复用仓内手写 HTTP 先例),零新依赖;监听地址由配置 `api.listen` 显式给出(建议 `127.0.0.1`),配置块缺省即关闭。gRPC StatsService 兼容层与 JSON 面在同一 `api.listen` 端口按连接首字节嗅探分流(HTTP/1.1 与 h2c 两面)。
- **鉴权**:`api.token` 配置后所有请求须带 `Authorization: Bearer <token>`(scheme 匹配大小写不敏感,RFC 9110 §11.7;token 以 `subtle` constant-time 比较),失败回 401 + `WWW-Authenticate: Bearer`(RFC 6750 §3);未配置 `api.token` 时无鉴权。
- **端点**(语义对照 StatsService):
  - `GET /stats?name=<counter>&reset=<0|1>` → `{"stat":{"name":..,"value":N}}`;计数器不存在返回 404 JSON 错误;
  - `GET /stats/query?pattern=<regex>&reset=<0|1>` → `{"stats":[{"name","value"}...]}`,空 pattern 返回全部;
  - `GET /online?user=<email>` → `{"stat":{"name":"user>>>EMAIL>>>online","value":N}}`;N 为该用户的去重客户端 IP 数(对齐 core OnlineMap;回环连接不产生 IP 条目,无 IP 时返回 0 而非 404;IP→lastSeen 明细经 gRPC 面 GetStatsOnlineIpList 提供);
  - `GET /sysstats` → `{"uptime":秒,"mem_alloc_bytes":N}`(对齐 GetSysStats 的最小子集);
  - `GET /status` → 只读运行时状态快照 JSON:`version`、`instance_id`(随机不透明标识)、`config_loaded_at`、`started_at`、`startup_ms`、`config_load_ms`、`state`、`ready`、`draining`、`uptime`、`connections{active,total}`、`statistics{uplink_bytes,downlink_bytes}` 与 `definitions` 字段说明;与 stats 端点同受 `api.token` Bearer 鉴权,不输出配置值、密钥、路径、对端地址、用户身份或 tag;`statistics` 只汇总已结束中继的 inbound 维度计数(中继完成时记账,活动中继不计,outbound/user 不重复累计)。`xun status -c <配置> [--json]` 经配置查询本机回环 `api.listen`,拒绝非回环地址且不输出 token。
  - `config_state` 对比服务端启动路径上的磁盘配置与最近成功应用的 JSON 快照，不比较文件空白、对象键序或外部资产。`disk_matches_runtime` 表示是否一致，`reload_enabled` 表示实例是否开启路由重载，`restart_required` 表示当前变化是否超出该实例的重载能力。文件不可读或无法解析时，一致性与重启判断均为 `null`。`last_reload` 记录最近一次重载结果，失败不替换快照。成功和失败次数分别由 `routing_reloads` 与 `routing_reload_failures` 给出。
  - 成功重载使此前发起的磁盘探测失效。并发探测中，较早发起的结果不能覆盖已完成的较新结果，超时也算完成。
- **计数基建**(接口无关):
  - `xray-proxy` 的 `stats/`（`mod.rs`）:`StatsRegistry`(`name → Arc<Counter>`,`Counter{AtomicU64}`);连接级聚合——字节计数在连接结束处一次性累加(数据路径无新增每块原子操作,满足高性能/轻量目标);在线 gauge 按对端 IP 去重计数(引用计数:连接建立 +1、结束递减、归零删项;回环连接注册表但不产生 IP 条目)。
  - 用户归属:VLESS 入站按 UUID 校验客户端,`config.rs` 客户端解析含 `email` 字段(uuid→{flow, email});未配 email 的客户端不产生 user 计数器(xray-core 同语义:无 email 不记)。
  - tag 计数:inbound/outbound 各自连接路径汇总到 `inbound>>>TAG>>>...` / `outbound>>>TAG>>>...`。
- **验收**:多用户流量计数 e2e——双用户同服跑真实流量,`/stats/query` 断言各 user 计数独立且量级正确;reset 后归零;在线 gauge 按去重 IP 语义增减(双连接同 IP 去重为 1)。行为钉子:当前 NOT-RUN（当前树无 stats API e2e）。

## 4. 边界

- 无历史/持久化,仅进程内累计。
- 未配 `api.token` 时无鉴权、仅本地;远程暴露由部署方反向代理或 `api.token` 解决。
- gRPC/StatsService 兼容、`GetStatsOnlineIpList`/`GetAllOnlineUsers`/`GetUsersStats` 等 IP 级明细由 gRPC 面提供;本文件不平行维护其 wire 语义与方法清单。
