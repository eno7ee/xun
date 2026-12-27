# UDP over mux / XUDP 设计

> 行为对齐目标：xray-core v26.10.17（源码参考树 `xray-core-src/`）；core 语义引用均附 file:line。

## 1. 目标与范围

### 1.1 目标

1. **rs 作为 Vision 客户端支持 UDP**:Vision 流控下 VLESS/REALITY 出站的 UDP 请求,按 core 语义改写为 `command = Mux` + `v1.mux.cool:666` 的 XUDP 独立帧流(outbound.go:303-307)。
2. **rs 服务端接受 UDP over mux**(两种形态):
   - **666 形态**:帧 SessionID 恒 0 的 XUDP 独立帧流(Vision 客户端或 cone 改写的 core 客户端发来);
   - **9527 复用形态**:常规 mux 会话中 Target=UDP 的 New(含 New 帧尾部 8 字节 GlobalID)。
3. **`-udp443` 流后缀(仅出站)**:出站 flow 白名单接受 `xtls-rprx-vision-udp443`,语义为放行 UDP/443 并在内部截断为 `xtls-rprx-vision`(outbound.go:246-258)。**入站不收该值**:core 入站仅匹配 XRV/空,其余 default 拒(inbound.go:550-588),core 客户端截断后才上线,网上不会出现该值——rs 入站保持现状拒绝,避免在抗探测代码段引入超集。
4. **服务端 Vision 双闸门对齐**(inbound.go:582-601):Vision+Mux 不再一刀切拒绝,按 core 的精确语义处理(§3.4)。

### 1.2 非目标(明确不做)

| 项 | core 行为 | rs 决定 | 理由 |
|---|---|---|---|
| 非 Vision 客户端的 cone 改写 | `cone && port∉{53,443}` 时 UDP 也改写 666(outbound.go:303 第二析取支) | 保持直发 `command=UDP` | core 服务端对非 Vision 账户的直发 UDP 全量接受;不影响互通,只影响服务端侧 NAT 复用路径 |
| proxyman 独立 XUDP mux 管理器 | `xudpConcurrency` 配置驱动的 9527 出站复用(handler.go:226-236) | 不做 | rs 出站 UDP 直发已可用;仅入站需要处理该形态 |
| `xudpProxyUDP443` 配置 | reject(默认)/allow/skip(xray.go:119-125) | 不做;Vision 的 UDP/443 由 flow 后缀语义承载(与 vless outbound 666 路径一致) | 该配置只作用于 proxyman 复用路径 |
| 反向复用、KeepAlive 主动发送 | — | 不做 | 与本设计无关 |
| 出站链式场景的逐跳满锥 | core 链式 VLESS 出站对 UDP+cone 同样 666 改写,per-packet Target 逐跳保留(outbound.go:303-320 递归) | rs 链式 UDP 退化为固定目的 | §1.2 第 1 条(非 Vision 直发)的推论;仅影响经 rs 链式转发的满锥保真 |

## 2. core 协议语义

### 2.1 帧布局(两形态同构)

`MetaLen(2B BE,含 SessionID,不含自身与载荷) | SessionID(2B BE) | Status(1B) | Option(1B) | [Target: network(1B)+port(2B BE)+addr(PortThenAddress)] | [ChunkLen(2B BE)+载荷]`

常量:Status New=1/Keep=2/End=3/KeepAlive=4;Option Data=0x01/Error=0x02;Network TCP=1/UDP=2;MetaLen ≤512(frame.go:119)。IPv6 目的 + GlobalID 的元数据最大约 31B,无溢出风险。

### 2.2 两种 XUDP 载体

| | 666 独立形态 | 9527 复用形态 |
|---|---|---|
| 载体 | 独立 VLESS 连接,`command=Mux`,目的 `v1.mux.cool:666`(**端口不上 wire**,Mux 请求不编码地址/端口,encoding.go:50-51,114-124) | 复用 mux 客户端的常规会话 |
| SessionID | 恒 0(xudp.go:105-106) | 从 1 递增(session.go:65-69) |
| 首帧 | New+Target(UDP)+GlobalID+首数据报(xudp.go:107-115) | New+Target(UDP)+GlobalID 尾巴;**纯元数据 New 无 GlobalID 尾巴**(writer.go:71-87 仅 `len(data)==1` 且 `data[0].UDP` 非空时置 `frame.UDP`,再由 frame.go:100-106 写出) |
| 后续 | Keep(±per-packet Target)+数据报 | 同左 |
| 判别 | `isMuxAndNotXUDP`(inbound.go:178-189):首帧 `SessionID==0 && bytes[6]==2`(Network UDP);<7 字节保守判「非 XUDP」 | 帧内启发式:New+OptionData+Target.UDP+余量≥8B → 尾 8B 为 GlobalID(frame.go:216-219,**无标志位**) |

备查:GlobalID 尾巴写出的完整条件是 `Inbound==nil && frame.UDP!=nil`(frame.go:87-102)——reverse mux 时尾巴是 Source/Local 而非 GlobalID;rs 无 reverse mux,读 frame.go 时勿混淆。

### 2.3 GlobalID

- 8 字节;core 客户端派生:`cone`(默认 true)且入站 Source 为 UDP 且入站协议 ∈ {dokodemo-door, socks, shadowsocks, tun} 时派生为 `blake3(BaseKey, inbound.Source.String())[..8]`,否则全零(xudp.go:65-80;名单曾含 wireguard,v26.10.17 起移除——rs 无 wireguard 入站,互通无影响);BaseKey 为进程随机 32B(xudp.go:49-58),故 GlobalID 只需进程内稳定,无需跨端协商;服务端**从不**校验 GlobalID 与源/目的的关系(表键仅进程内有效)。
- **rs 派生**:`blake3(BaseKey, "<源地址>:<端口>|<目的地址>:<端口>")[..8]`——**键入源+目的而非仅源**。理由:rs SOCKS UDP 是 per-dest 关联模型(每目的一条 666 连接),仅按源派生会使同源异目的在服务端互相逐出(server.go:206-227 命中即 detach 旧会话并回 End,DNS+QUIC 并发即互杀);混入目的后,同源同目的的重连仍复用上游(NAT 稳定,XUDP 的存在意义),异目的天然隔离。服务端表键语义不受影响(从不校验键与源/目的的关系)。
- 服务端语义(XUDPManager,server.go:195-254):非空 GlobalID 命中表时**复用既有上游 UDP link**（旧 mux 会话被逐出并**收到 End**，`x.Mux.Close(false)` 使旧 handle() 收尾发 End，session.go:188-202）。未命中时新建；上游 dispatch 失败则**断整条 mux 连接**(server.go:238)。命中时 New 帧携带的首数据报显式写入旧上游、失败才转投新上游(server.go:217-226);未命中新建后同样写入首包(:240)。
- 生命周期:会话 End 后上游转 `Expiring` 保留 1 分钟可被同 GlobalID 重挂载,过期中断删除(session.go:195-199,239-253)。core 的 XUDPManager 是**进程级全局**(session.go:232-254),跨 VLESS 连接共享;rs 取 handler 级共享(§3.4 第 3 项),同为跨连接。
- **空 GlobalID 必须按普通 UDP 会话处理**(server.go:195 注释 MUST ignore empty Global ID)。
- 并发防护:core 以 `Initializing` 状态占位,并发命中未就绪条目 → 丢包并回 End(server.go:207-213);rs 镜像(§3.4 第 3 项)。

### 2.4 数据报与帧的映射

- **一数据报一帧**(Packet 模式,不跨帧分块;Stream 模式才 8KiB 切分,writer.go:104-115)。
- **尺寸水印**:core 写端丢弃条件为 `length == 0 || length+666 > buf.Size`(xudp.go:100),`buf.Size = 8192`(buffer.go:13),故**上行数据报 > 7526B 静默丢弃**;读端任何 > 8192 的载荷块在 core 沿错误路径断掉**整条**连接(mux/reader.go:41-43 显式 `size > buf.Size → error`)。rs 两端镜像该规则(§3.3 第 1 项、§3.4 第 3 项),避免 65507B 上行报文或上游大包毒化隧道。rs mux parse 的 8192 chunk 上限不补(u16 ChunkLen + MetaLen 已兜底,无互通后果)。
- per-packet Target:Keep 帧可携带目的(满锥),**读端必须先看 `meta[4]==2` 再解析**(frame.go:144-145 注释 MUST check the flag first)。
- 空载荷帧(纯元数据)合法;空数据报(0 长)在写端丢弃(xudp.go:100)。

### 2.5 666 读端规则(xudp.go:145-206,rs 客户端下行)

`MetaLen < 4` 即 EOF;Status 取 2 为 Keep(`l>4 && bytes[4]==2` 先验 flag 再解析 per-packet Target)、取 4 为 KeepAlive(丢弃载荷)、**其他取值(含 New=1、End=3)一律 EOF 断链**;载荷块条件为 Option 字节**精确等于 1**(`b.Byte(3) == 1`,非位与)。即正常服务端只发 Keep;End 与异常都表现为链路终止。

### 2.6 服务端 Vision 双闸门(inbound.go:550-601)

1. **请求 flow 为空 + 账户 flow=XRV**:`command==TCP || isMuxAndNotXUDP(first)` → 拒(inbound.go:582-586,「TLS in TLS characters」防探测);**XUDP(666)豁免**(plain 入站的全 flow 拒绝与此闸门不同物)。
2. **command==Mux && 账户 flow=XRV**(inbound.go:599-600,主语是**账户 flow**,与请求 flow 无关):`ContextWithAllowedNetwork(UDP)` → mux server 对 Target 非 UDP 的会话报错断整条链(server.go:189-193)。
3. 请求 flow=XRV + 裸 `command=UDP` → 拒(inbound.go:554-556)。

### 2.7 `-udp443` 语义(outbound.go:246-258)

flow 后缀仅两个效果:`allowUDP443 = true`、流值截断回 `xtls-rprx-vision`(`flow[:16]`)。Vision 下 `UDP && port==443 && !allowUDP443` → 客户端本地报错 `"XTLS rejected UDP/443 traffic"`(**先于 666 改写**,outbound.go:255-258 在 :303-307 之前);放行后走 666。非 Vision 的 53/443 豁免改写属 cone 条件(§1.2 不做)。

## 3. rs 设计

### 3.1 codec 层(`crates/xray-vless/src/mux.rs`)

1. `FrameMetadata` 增字段 `global_id: Option<[u8; 8]>`:
   - `wire_len`:有则 +8(追加在 Target 之后,MetaLen 随之);
   - `parse`:New 且 `options` 含 DATA 且 `target.network==UDP` 且 Target 后余量 ≥8 → 提取(frame.go:216-219 启发式逐条件对齐:四条件缺一不提取);其余情形余量照旧静默忽略(现有行为,向后兼容——core 客户端的 XUDP New 今天就能被 rs 解析不报错);
   - `encode`:有则追加。
2. `FrameMetadata::keep` 增带 Target 变体(服务端回程 per-packet;encode 路径复用既有 target 序列化)。
3. 新增判别辅助:`is_mux_and_not_xudp(first: &[u8]) -> bool`(666 入口判别:`len<7 → true(非 XUDP)`;`!(first[2]==0 && first[3]==0 && first[6]==2)`,镜像 inbound.go:178-189)。服务端判定 XUDP 挂载直接读 `FrameMetadata::global_id` 并按 core「MUST ignore empty Global ID」做全零过滤,不另设帧内谓词。

不变式:GlobalID 的有无与 core 完全同条件(纯元数据 New 不带尾巴;四条件启发式);不为「让服务端识别」而偏离。

### 3.2 GlobalID 派生(客户端)

`blake3(key=进程随机 32B, "<源地址>:<端口>|<目的地址>:<端口>")[..8]`(键入源+目的);BaseKey 用 `rand::thread_rng()` 生成一次(lazy)。新增 workspace 依赖 `blake3`(RustCrypto,纯 Rust,根 `[workspace.dependencies]` 声明)。测试锁定:同源同目的跨关联稳定;同源异目的不同。

### 3.3 666 形态客户端(`crates/xray-proxy`)

1. 新模块 `handler/xudp.rs`:`XudpFlow`(读写半 `Mutex<Box<dyn …>>`,镜像 `UdpVlessFlow` 形状):
   - **send**:首报文 → `New(Target=关联目的, UDP) + GlobalID + OptionDATA + chunk`;后续 → `Keep + OptionDATA + chunk`;SessionID 恒 0;**0 长报文与 >7526B 报文静默丢弃**(xudp.go:100 水印镜像,记日志);
   - **recv**(镜像 §2.5):`MetaLen<4 → EOF`;Keep → Option 字节**精确等于 1** 时读 chunk 为数据报,per-packet Target **解析但忽略**(rs UDP 关联目的固定,与 §1.2 同一模型);KeepAlive → 弃;其他 → EOF。EOF 语义 = 关联结束(对齐 core:上层不区分 End 与故障,统一关)。
2. `reality/outbound.rs` 的 Vision+UDP 路径(:190):先做 UDP/443 闸门(无 `-udp443` → `UnsupportedFlow("XTLS rejected UDP/443 traffic")`,文案对齐 core),通过后 `connect_with_command(Command::Mux)`(Vision addon 既有路径照发,对齐 core 666 请求带 XRV addons)→ `VlessResponseLayer` → 拆读写半 → `XudpFlow`。该连接生命周期 = UDP 关联生命周期(关联结束即 shutdown)。
3. `UdpOutbound` 增变体 `Xudp(XudpFlow)`(udp_datagram.rs),send/recv 面与既有变体同型。
4. flow 白名单:**仅出站** `parse_vnext`(vless_outbound.rs)加 `xtls-rprx-vision-udp443` arm(内部归一化为 XRV + `allow_udp443` 标志,仅出站闸门消费);**入站 `resolve_flow` 不动**(default 拒即 core 行为)。
5. `mux_outbound.rs:804-810` 的配置级 Vision+Mux 互斥**不动**:666 内部拨号不走 MuxManager 与该配置闸门(它是「用户配置 mux.enabled + Vision flow」的拒绝,core 同样拒绝该组合;666 是程序内部行为)。

### 3.4 服务端(`mux_inbound.rs` + `session.rs`)

1. **入口路由(`session.rs`)**:
   - command=Mux && **账户** flow=XRV(无论请求 flow 是 XRV 还是空,对齐 inbound.go:599 主语)→ 回响应头,`mux_inbound::serve(..., allowed_network: Some(Udp))`;
   - 其中**请求 flow 为空**的进入者,先以种子载荷首帧做 `is_mux_and_not_xudp` 判定(inbound.go:582-586 镜像):非 XUDP → 拒(文案对齐 core「client flow is empty…」),XUDP → 放行;
   - 其余(非 Vision 账户)→ 现状路径,`allowed_network=None`。
2. **`allowed_network=Some(Udp)` 强制**:mux 帧循环内 Target 非 UDP 的 New → **断整条隧道**(server.go:189-193 语义,非 End)。
3. **UDP-target New**:
   - 提取 GlobalID(3.1 解析结果);
   - **空 GlobalID → 普通会话**:`dispatcher.open_udp(tag, target, peer)`(connected,固定目的)+ 数据报泵:帧 payload → `udp.send`;`udp.recv` → `Keep{id, chunk}`;上行为 Keep 携带异于会话目的的 Target → 忽略(固定目的模型,日志);会话级 idle = `CONN_IDLE` 300s(**机制与 core 不同、数值同源**:core 无 mux 会话级 idle,但其上游 dispatch 链路受 policy connIdle 300s 约束,`outbound.go:293-298 CancelAfterInactivity`);
   - **非空 GlobalID → XUDP 注册表**:`XudpRegistry`(Mutex<HashMap<[u8;8], Entry>>,Entry = {upstream, status: Initializing/Active/Expiring, expire, cancel 令牌}),**handler 级持有**(Arc,入站 handler 构造处创建,贯穿 session→mux_inbound 传入;core 为进程级全局 session.go:232-254,rs 取 handler 级同为跨连接):
     - 未命中 → **锁内占位 Initializing** → 锁外经 dispatcher 新建**非连接**上游(§4 第 1 项)→ 成功填 upstream 转 Active,失败删位并**断整条隧道**(server.go:238);
     - 命中 Initializing(并发未就绪)→ 丢包并回 End(server.go:207-213 镜像);
     - 命中 Active/Expiring → 复用上游。旧会话仍有权使用该 ID 时先回 `End{old_id}` 再移交；同一隧道内重复 New 已替换该 ID 时，旧会话静默退出，不再发 End 或 Keep。重挂载先等待旧下行泵停止读取，再尝试发送 New 携带的有效首数据报。DNS 首包提交期间继续排空旧应答，提交后才发布新路由。复用上游遇每包错误时改用新上游再试一次，新上游的每包错误仅丢弃该包。流式上游写入或刷新失败时结束该会话并回 `End{error:true}`，不重放可能已部分写入的数据，其他会话不受影响；
      - 上行:Keep 帧带 Target → `send_to(target)`,不带 → `send_to(会话目的)`;per-packet Target 含域名时解析后仍由 `send_to` 走 socket,会话缓存最近一次成功解析的 `(Destination, SocketAddr)`,同一目标重复出现不再进入系统解析器;
     - 下行:`recv_from` 源地址 → `Keep{id, Target=源}`(满锥回程);读失败区分链路失效与每包失败:流式上游(Vless/XUDP 666)的 I/O 或解析错误、以及数据报式上游的 `UnexpectedEof` 表示链路中断 → 回 `End{error:true}`(与普通会话读失败同理)、上游转 Expiring、泵退出;超出 8 KiB 缓冲的数据报、DNS 查询失败、单目的 socket 错误按每包丢弃后继续;
     - 会话 End 后 Entry 转 Expiring(now+60s)。registry 清扫由独立 sweeper task 执行(首个 UDP mount 时惰性启动,分钟 cadence;独立于隧道 tick——并入会泄漏 socket)。非连接 socket 生命周期随 Entry:注册表持有每个 Global ID 的下行泵句柄,重挂载替换(中止旧泵)、条目删除时中止该泵,socket 随泵释放(下行泵停在 `recv_from`,条目消失它自身无从察觉)。下行泵启动时解析一次挂载路由并持有上游句柄,每包只读路由的活跃原子位与活动戳,不逐包取注册表锁或克隆路由;条目离开 Active 后泵继续排空并丢弃,直到被替换或被 abort。上行中继持有会话命令通道的弱引用,隧道消亡时通道关闭,条目随即转 Expiring,不会占着名额等到 300s 空闲预算;
     - **条目上限**:唯一 Global ID 条目数上限 1,024(与 N_udp 同档)。到顶时先回收一个 `Expiring` 条目并中止其泵;若全部条目都在 `Initializing`/`Active`,拒绝新关联并回 `End{error:true}`,不驱逐活跃会话。core 无此上限,这是有意差异,把注册表内存与上游 socket 数压进 1 GiB 包络;
     - 泵形态:并列新增 `relay_udp_session`(现 `relay_session` 是 TCP 字节流形状,不复用);End/未知会话/隧道死亡语义与 TCP 会话一致;**下行 recv 缓冲 8192**(§2.4 水印镜像),上行 >7526B 丢弃。
4. `is_mux_and_not_xudp` 见 §3.1 第 3 项;种子 <7B 拒绝分支有专门测试。
5. **Vision 解帧**:Vision 账户的 mux 隧道(666 即其载体)在帧解析前先经 `wrap_vision` 解 Vision 帧——请求头后 payload 作为 VisionReader 前缀,mux 种子置空(对齐 core 在 mux server worker 之前包 VisionReader/Writer);非 Vision 路径与 plain 入站不经过该包装。`admit_mux` 的 flow-empty 探针不受影响(该形态的请求无 Vision 帧)。

### 3.5 空闲与生命周期汇总

| 对象 | rs 口径 | core 口径 | 关系 |
|---|---|---|---|
| mux 隧道(客户端/服务端) | 16s/60s「零会话+无新增」 | 同 | 不变;活跃 UDP 会话钉住隧道 |
| mux UDP 会话(含 666) | `CONN_IDLE` 300s | 无 mux 会话级 idle;上游链路受 policy connIdle 300s(outbound.go:293-298) | 机制不同、数值同源 |
| XUDP 上游(服务端注册表) | Expiring 60s | 60s(session.go:196) | 一致 |
| 666 客户端连接 | = 关联生命周期 | 同(Process 退出即断) | 一致 |

## 4. 决策点

1. **XUDP 上游 socket 的 dispatcher 接线**:`dispatcher.open_udp` 增 `per_packet: bool`,Freedom 分支按需 bind 非连接 socket 并以新变体 `UdpOutbound::FreedomUnconnected(Arc<TransportUdpSocket>)` 返回(send_to/recv_from);Vless/Blackhole 分支忽略该标志维持固定目的。论证:core 链式 VLESS 出站对 UDP+cone 同样 666 改写并逐跳保留满锥——rs 链式退化为固定目的是 §1.2 非 Vision 直发决定的推论,不是「core 也退化」;per_packet 语义在 Vless/Blackhole 路径静默降级为固定目的。per-packet 目标解析策略见本文 §3.4 第 3 项;非连接 socket 生命周期随注册表 Entry。
2. **非 Vision cone 改写不做**(上游已知差异)。
3. **per-session 300s idle**:机制不同、数值同源,不做「自有加固」定性。
4. **blake3 依赖**:保留(RustCrypto,根 workspace 声明;输入为源+目的,有真实用途)。
5. **flow-empty + Vision 账户 + 非 XUDP mux**:Warning 级日志 + 连接拒绝,文案对齐 core。

## 5. 行为钉子

| 行为 | 钉子 |
|---|---|
| codec 金标 | `crates/xray-vless/src/mux.rs` 内测试:XUDP New(+UDP Target+GlobalID+chunk)逐字节金标;纯元数据 New 无 GlobalID 尾巴;Keep±Target 往返;GlobalID 提取四条件正负例;`is_mux_and_not_xudp` 判别;越界余量(<8B)不提取;种子 <7B 拒绝分支 |
| 666 客户端 | `crates/xray-proxy/src/handler/xudp.rs` 内测试:帧序列(首报文随 New、次报文 Keep、下行 Keep→数据报、KeepAlive→弃、End→EOF、服务端主动 End→客户端 EOF);UDP/443 无后缀拒、有后缀放行;GlobalID 同源同目的跨关联稳定、同源异目的不同;>7526B 上行丢弃、8192 下行缓冲 |
| 服务端 | `crates/xray-proxy/src/handler/mux_inbound.rs` 内测试:UDP New(空 GlobalID)泵回环(假 UdpOutbound);GlobalID 重连复用上游 + 旧端收到 End + Expiring 60s;命中/新建路径首包必达;并发未就绪 Initializing 占位回 End;`allowed_network=Udp` 下 TCP New 断链;666 形态(全 0 会话)回归;双向超限水印 |
| 入站闸门 | `session.rs`/`flow.rs` 内测试:Vision+Mux 放行且 UDP-only;flow-empty+Vision 账户+常规 mux 拒、+XUDP 放行;入站拒 `-udp443` |
| e2e interop | `crates/xray-bin/tests/xudp_interop.rs`:core 客户端(Vision)→ rs 服务端 666;rs 客户端(Vision)→ core 服务端 666;UDP/443 闸门(无后缀客户端本地拒且同关联其他目的地存活、有后缀 443 echo 往返);rs↔rs Vision 回环;core 客户端(mux+xudp 配置)9527 复用形态;同源双目的地(DNS+QUIC)交错往返互不逐出 |

## 6. 风险与对策

| 风险 | 对策 |
|---|---|
| GlobalID 判别无标志位,启发式写错即静默错路由 | 金标负例锁死四条件(含 OptionData);与 frame.go:216-219 逐条件对照 |
| 666 读端把 New/End 都折叠为 EOF,客户端无法区分正常结束与故障 | 镜像 core(不区分);日志分级区分即可 |
| 活跃 UDP 会话长期钉住隧道 | per-session 300s 兜底(机制不同、数值同源);XUDP 上游 60s 回收 |
| 删除 Vision+Mux 一刀切拒绝扩大攻击面 | `allowed_network=Udp` 强制 + 双闸门对齐;负例测试覆盖 |
| blake3 输入格式与 core 不一致 | 服务端**从不**校验 GlobalID 与源/目的的关系(core 亦然,表键仅进程内有效);测试只锁「同源同目的稳定/异目的不同」 |
| per-packet 域名解析逐包开销 | 直连场景低频(满锥回程源多为 IP);会话内缓存最近一次成功解析,失败下次重试 |
