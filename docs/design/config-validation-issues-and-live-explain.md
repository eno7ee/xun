# 配置校验的结构化问题与运行中实例的选路解释

> 行为钉子见 §3，验收判据见 §4

## 1. 背景与动机

两个面向宿主/进程消费者的能力缺口：

**① 校验错误缺少结构化定位。** `Config::compile()` 是启动校验的单一入口，遇到第一个错误即停，不指出是哪个分段、哪个字段。以进程方式集成内核的宿主（如独立客户端）在"导入配置前的预览"场景里，需要**结构化的、可逐条定位的问题列表**，而不是一条不可解析的文本；当前由 `validate --json`、`--strict`、`--compat` 与 `config show`/`config diff`/`doctor` 复用同一诊断遍历提供。

**② 运行中的实例不能解释自己的选路。** `explain` 子命令对**重新 compile 的配置副本**做决策重放；`Dispatcher::explain_route` 是公共 API，但运行中的服务器没有暴露它的入口。配置文件本身由宿主持有并喂给内核时，"解释这份文件"与"解释正在运行的实例"尚且一致；一旦内核具备配置热更新（或宿主希望在运行态确认决策），副本与实例就可能分叉。公共库形态的嵌入方同样需要这个入口。

## 2. 设计

### 2.1 `ConfigIssue` 与 `Config::validate_detailed()`

```rust
/// One problem found while validating a configuration, as produced by
/// [`Config::validate_detailed`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigIssue {
    /// Stable path of the failing section: `"config"`, `"fakeDns"`, `"dns"`,
    /// `"inbounds[<tag>]"`, `"routing"`.
    pub path: String,
    /// What is wrong; identical to what `compile` fails with.
    pub message: String,
    /// Optional suggestion for the caller.
    pub hint: Option<String>,
}
```

放置于 `crates/xray-proxy/src/compile.rs`（与编排逻辑同文件）。分段模型与 `compile()` 的真实结构一一对应：

| 段 `path` | `compile()` 中的对应代码 | 依赖 |
|---|---|---|
| `config` | `self.validate()` | 无 |
| `fakeDns` | `compile_fakedns(self)` | 无 |
| `dns` | `DnsResolver::from_config(...)`（仅当配置了 dns） | `fakeDns` |
| `inbounds[<tag>]` | `compile_unix_socket` → `build_inbound_upgrade` → `parse_max_connections` → `compile_sniffing` → `compile_dokodemo` → `compile_clients` → `compile_reality` | sniffing 依赖 `fakeDns` |
| `routing` | `Dispatcher::build_with_dns(...)` | `dns` + 全部入站 sniffings |

**语义**：

- 段内 fail-fast（每个入站记首个失败检查），段间 collect（一个入站的问题不掩盖另一个入站的问题）。
- 依赖失败时依赖段跳过，跳过不产生 issue（issue 只表达"配置有错"）。`routing` 段仅在前段全部干净时评估（它消费 dns 与 sniffings 构件）。
- **不变量**：`validate_detailed().is_empty()` 与 `compile().is_ok()` 两者同时成立或同时不成立——由配置语料上的逐例测试钉死。
- 不新增 `ProxyError` 变体（`ErrorClass::of_proxy` 的穷举匹配不受扰动）；不改动既有 51 处错误产生点。

**关键前置重构**：把 `compile()` 的入站循环体提取为共享 helper：

```rust
fn compile_inbound(
    inbound: &InboundConfig,
    geo: &mut GeoAssets,
    fakedns: Option<&Arc<FakeDnsEngine>>,
) -> ProxyResult<(CompiledInbound, crate::sniff::Sniffing)>
```

`compile()` 与 `validate_detailed` 调用同一段代码——单一权威由构造保证，两入口不可能漂移。

### 2.2 `validate --json`/`--strict`/`--compat` 与只读诊断（进程边界面）

`validate --json` 校验通过输出 `{"valid":true,"inbounds":N,"outbounds":M}`；失败输出 `{"valid":false,"issues":[ConfigIssue...]}`，退出码非零。存在警告或信息项时附带 `warnings`/`info` 数组。`--strict` 将警告提升为错误。`--compat` 附加 `compatibility` 报告，分类包括 `compatible`、`divergent`、`unimplemented`、`xun-extension` 和 `invalid`。

同一诊断遍历还支撑三个只读命令：

- `xun -c <cfg> config show [--json]`：静态预览归一化配置与字段来源（`config`/`default`/`normalized`），敏感值按字段路径脱敏。可以预览解析成功但编译失败的配置，`valid` 表示校验结论。
- `xun config diff <old> <new> [--impact] [--json]`：比较默认归一化后的语义差异（对象键序忽略、数组顺序敏感），输出 `equal`/`changes` 并脱敏。相同退出 0，有差异退出 1，任一侧无法读取、解析或编译退出 2。`--impact` 附加整体与逐项的应用影响，不改变退出码；原始 JSON 在热重载允许范围之外的变化优先于归一化相等的结论。
- `xun -c <cfg> doctor [--json]`：汇总配置是否存在/可读/权限位/有效性、环境版本与资产目录依赖，合并 `diagnose` 的脱敏问题、警告与提示；错误或无效时非零退出，不修改文件。

`xun -c <cfg> status [--json]` 查询运行实例。它读取配置的 `api.listen`，仅向回环地址发起 `GET /status`。

进程形态的宿主以 `xun validate -c <cfg> --json` 作为导入预览的校验关口——stdout 为机器可读产物，与 `import`/`explain`/`genconfig` 的"stdout 即产物"约定一致。

### 2.3 `ProxyServer::explain_route()`

对齐 `ProxyServer::route()`（`server.rs`）的转发范式：

```rust
impl ProxyServer {
    /// Explain the routing decision for a simulated connection against the
    /// configuration this server was initialized with — the same walk and
    /// verdict the `explain` subcommand produces from a fresh compile.
    pub async fn explain_route(&self, input: ExplainInput) -> ProxyResult<RouteExplanation> {
        let dispatcher = Arc::clone(&*self.dispatcher.read().await);
        dispatcher.explain_route(input).await
    }
}
```

- 锁纪律：先 `Arc::clone` 再让读锁守卫随语句释放，不跨 `.await` 持锁。
- 无状态门控（与 `route()` 一致）。`init()` 之前 dispatcher 为空，返回既有的 `unknown inbound tag ... (configured inbound tags: <none>)` 错误——与 explain 子命令对未知 tag 的行为同构。
- 可用 inbound tags 由宿主经 `ProxyServer::inbound_manager().tags()` 自行枚举（已是公共 API）。

## 3. 行为钉子（测试）

| 行为 | 测试位置 | 断言 |
|---|---|---|
| 单一权威不变量 | `compile.rs` 测试模块，配置语料逐例 | `validate_detailed().is_empty() == config.compile().is_ok()`（语料覆盖每类已知失败：空 inbounds、空 outbounds、REALITY+`ws` 出站、缺 `publicKey`、`shortId` 非 hex、非法 `maxConnections`、dns nameserver 非法、routing 目标缺失、正常配置；vision + 非 tcp 不是编译期失败，vision flow 校验在请求时进行，见 `handler/flow.rs`，未纳入语料） |
| 段独立性 | 同上 | 入站 A 坏 + 入站 B 好 → 恰一条 `inbounds[A]`；两坏 → 两条 |
| 跳过语义 | 同上 | dns 坏 + routing 坏 → 只报 dns；修好后重验 → routing 出现 |
| 路径稳定性 / serde | 同上 | 已知样例的 `path` 精确匹配；`ConfigIssue` 序列化为 snake_case |
| `compile_inbound` 提取行为零变化 | 现有 compile 测试全量 | 原样通过 |
| 等价钉子（运行实例 == 副本） | `server.rs` 测试模块 | `init` 后 `server.explain_route(input)` 与 `config.compile()` 后 dispatcher 的同名调用结果逐字段一致（比较 JSON value） |
| init 前行为 | 同上 | 错误含 `configured inbound tags: <none>` |
| tag 枚举一致 | 同上 | 错误信息列出的 tags == `inbound_manager().tags()` |
| `validate --json` | `xray-bin` 测试 | 通过/失败两种输出的 JSON 形状；退出码语义不变 |

## 4. 验收判据与复现

```sh
cargo nextest run -p xray-proxy            # 库侧全部用例
cargo nextest run -p xray-bin              # validate --json
cargo nextest run --workspace              # 收尾全量
cargo clippy -p xray-proxy -p xray-bin --all-targets
```

- 既有错误产生点（`compile.rs` 的 `ProxyError::Config` 各处）内容零变化（提取 `compile_inbound` 仅搬移）；`ProxyError` 枚举 diff 为零。
- `ConfigIssue` / `validate_detailed` / `explain_route` 均带完整英文 rustdoc（`missing_docs` 已开）。

## 5. 不做什么

- 不做字段级 `path`（如 `outbounds[0].streamSettings.realitySettings.publicKey`）——那需要把全部错误产生点结构化，是独立立项；分段级 path + 既有 message 已满足定位需求。
- `hint` 只由固定规则生成（未知键最近邻建议、枚举候选、迁移提示），不做自然语言生产。
- 不改动 `Config::validate()`（保留为库 API，不在启动路径）。
- 不在本设计内处理连接级观测（路由决策的运行时可见性）——那是日志/控制面边界上的独立设计。
