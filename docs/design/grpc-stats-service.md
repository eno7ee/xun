# gRPC StatsService 兼容层设计

> 行为对齐目标:xray-core v26.10.17(`app/stats/command/{command.proto,command.go}`、`app/stats/{stats.go,online_map.go,counter.go}`);`GetUsersStats` 另对照 xray-core main;面板调用面以 3x-ui(`internal/xray/api.go`)为准。

## 1. 背景

控制面首版为 HTTP/1.1 JSON(`api.listen`)。现有面板/CLI 生态依赖 xray-core 的 gRPC StatsService(HTTP/2 + protobuf)读取计数器;rs 兼容该 wire 面,即可被面板工具零改动读取统计。计数基建(命名、归属、聚合)命名对齐 core,本设计覆盖 wire 层与在线跟踪缺口。

## 2. 对照结论

### 2.1 面板实际调用面(3x-ui,`internal/xray/api.go`)

- **`QueryStats`(主力,唯一必选)**:流量统计周期调用,**空 pattern**(返回全部计数器)、`reset=false`(面板自算增量,从不复位)。面板自行用正则解析计数器名(`(inbound|outbound)>>>([^>]+)>>>traffic>>>(downlink|uplink)`、`user>>>([^>]+)>>>traffic>>>(downlink|uplink)`),不依赖服务端匹配语义。
- **`GetUsersStats`(在线用户+IP)**:一次 RPC 取全部在线用户及其源 IP(仅较新版本 core 提供;3x-ui 对 `Unimplemented` 优雅降级:面板仍工作,仅在线 IP 明细缺失)。
- **其余 5 个方法 3x-ui 不调用**(`GetStats`/`GetStatsOnline`/`GetSysStats`/`GetStatsOnlineIpList`/`GetAllOnlineUsers`)。
- 连接形态:**h2c 明文**连 `127.0.0.1:<apiPort>`(`grpc.WithTransportCredentials(insecure)`);面板对错误码的容错:`codes.Unimplemented`(老 core 缺 RPC)、消息文本包含 `not found` 等。

### 2.2 方法面与语义(core 双版本对照)

服务共 7 个方法(v26.10.17 含全部;`GetUsersStats` 为较新版本新增):

| 方法 | 语义 | rs 行为 |
|------|------|---------|
| `GetStats(name, reset)` | 计数器不存在 → gRPC status `NotFound`(5),消息 `"<name> not found."`;`reset=true` 返回旧值并清零 | 直接映射 StatsRegistry |
| `QueryStats(pattern, reset)` | **子串匹配**(旧版 `strmatcher.Substr`;main 内联 `strings.Contains`,同义),空 pattern 返回全部 | 直接映射;与 HTTP/JSON `/stats/query` 的正则语义不同(各按各的 wire 面保真) |
| `GetStatsOnline(name)` | `GetOnlineMap(name).Count()`,即去重在线 IP 数;名字不存在 → `NotFound` | gauge 读去重 IP 数 |
| `GetStatsOnlineIpList(name)` | 该用户 `ip → lastSeen(unix 秒)` map;无在线表 → `NotFound` | 提供 |
| `GetAllOnlineUsers()` | 在线表 `Count()>0` 的用户列表 | 提供 |
| `GetSysStats()` | Go runtime 统计 + Uptime | 提供 Uptime;其余字段(NumGoroutine/NumGC/Alloc/…)无 Go runtime 对应,采用近似映射 |
| `GetUsersStats(include_traffic, reset)` | 遍历全部用户在线表:`Count()==0` 跳过;email 从 `user>>>EMAIL>>>online` 切出;`include_traffic=true` 时按 `user>>>EMAIL>>>traffic>>>uplink/downlink` 后缀补流量(仅在线用户),`reset` 只作用于这些流量计数 | 提供(对照 main) |

### 2.3 OnlineMap 语义(v26.10.17 `app/stats/online_map.go`)

- 按 **IP 引用计数**:连接建立 `AddIP(ip)`(计数 +1,`lastSeen=now`;已有条目同样刷新 lastSeen)、连接结束 `RemoveIP(ip)`(计数 −1,归零删除)。
- **`127.0.0.1` 与 `[::1]` 不跟踪**(字符串精确匹配;回环连接不产生 IP 条目不计入 Count,但带 email 的连接仍注册空表,因此 `GetStatsOnline` 对仅回环连接的用户返回 0 而非 `NotFound`)。
- `Count()` 为有存活引用的去重 IP 数;`user>>>EMAIL>>>online` 计数器即该值。
- rs 接线点:入站鉴权出 email 后对 peer 地址 `AddIP`,连接收尾 `RemoveIP`(与 OnlineGuard 同生命周期)。

### 2.4 wire 层(gRPC over HTTP/2)

- **服务名双注册**:core 同时注册 `xray.app.stats.command.StatsService` 与 v2ray 兼容别名 `v2ray.core.app.stats.command.StatsService`(同名方法面);rs 按路径前缀接受两者。
- 方法路径:`/<service>/<Method>`,一元 RPC;请求/响应体为 5 字节 gRPC 前缀(1 字节压缩标志 + 4 字节大端长度)+ protobuf 消息。
- 响应尾随 HTTP/2 trailers:`grpc-status: 0`(成功)或错误码(`NotFound=5`、`Unimplemented=12`、`InvalidArgument=3`);`grpc-message` 百分号编码(gRPC over HTTP/2 规范)。
- content-type `application/grpc`(客户端 h2c 先验知识直连,无 ALPN/TLS 参与;API 面不触 TLS 硬约束)。
- protobuf 消息共 9 个,字段极小(string/bool/int64/uint32/嵌套/repeated/map);`GetStatsOnlineIpListResponse.ips` 是 `map<string,int64>`(protobuf map = repeated 含字段 1 key/2 value 的消息)。

## 3. rs 设计与决策

- **protobuf**:手写编解码(`geodata.rs` 先例;消息小、字段固定,金标单测锁字节)。
- **HTTP/2**:引入 `h2` crate(纯 Rust、tokio 原生、hyper 底层),gRPC 分帧/trailers/错误码手写在 h2 stream 之上;不引入 tonic/prost 全家桶。
- **端点形态**:同端口复用——连接首字节嗅探 HTTP/2 prior-knowledge 前导(`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`,24 字节确定性强)分流到 h2 或既有 HTTP/1.1 handler;面板侧零新配置。备选独立 `api.grpcListen` 端口不采用(多一个配置项与监听)。
- **鉴权**:沿用 `api.token`,Bearer 映射为 gRPC `authorization` metadata;配置 token 后 gRPC 面要求 `authorization` Bearer,失败回 `Unauthenticated`(16) `unauthorized`;未配置时无鉴权(3x-ui 场景为本地回环)。
- **在线基建**:`StatsRegistry` 含 OnlineMap(`Mutex<HashMap<IpAddr, (refcount, lastSeen)>>`),入站接线 AddIP/RemoveIP;`user>>>EMAIL>>>online` gauge 读去重 IP 数,HTTP/JSON `/online` 同语义(与 core 对齐)。对照补充:core VLESS 服务端响应惰性——2 字节响应写入缓冲 writer,随首个下行载荷一并发出(`inbound.go` `SetFlushNext`),对静默目标不单独发响应,e2e 客户端须握手后立即写载荷。
- **错误面**:`NotFound` 消息逐字节对照 `"<name> not found."`;未实现方法回 `Unimplemented`(面板容错点)。
- **行为钉子**:当前 NOT-RUN（当前树无 gRPC stats e2e）。

## 4. 关键决策

| 决策点 | 选择 | 理由 |
|---|---|---|
| A 端点形态 | 同端口嗅探复用 | 面板侧零新配置 |
| B HTTP/2 依赖 | 引入 `h2` | 纯 Rust、tokio 原生;全自研 HTTP/2+HPACK 工作量不可比 |
| C 方法范围 | 提供全部 7 个方法(wire 面 + OnlineMap 在线面 + `GetUsersStats`) | 最小面方案(仅 `GetStats`/`QueryStats`/`GetSysStats`,其余回 `Unimplemented`)使面板在线 IP 明细缺失 |

## 5. 边界

- HandlerService(AddInbound/热更)、RoutingService 不在范围:那属于面板托管 core 的场景,与统计读取无关,有需求另行设计。
- gRPC streaming/反射服务不需要(core 也未提供)。
- `GetSysStats` 的 Go runtime 字段为近似映射,不做 Go 数值级对照。
