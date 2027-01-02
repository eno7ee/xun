# 验证覆盖矩阵与真实 steering

> 运行结果不进文档,由命令在验证时产生;本文定义层、命令与状态语义。

## 1. 背景

- 验证面按层组织:每层一条复现命令,明确环境与参考资产;状态语义统一为 PASS/SKIP/NOT-RUN;缺资产时的行为逐层显式——必须 fail loud 的层与允许跳过计数的层分开。缺少资产不得虚假通过。
- **参考资产**:pinned xray-core v26.11.9(`xray-core-bin/xray`,整目录 `.gitignore`,不入仓);geo 资产(Loyalsoldier v2ray-rules-dat 202610162206,同目录不入仓);fuzz corpus/seeds 在独立 `fuzz/` workspace。资产均不入仓,矩阵行写明获取方式与缺资产行为。
- **真实 steering**:单测覆盖目的地合成、环回判定、cmsg 字节级解析。透明入站的端到端转向由 §3 脚手架在特权环境验证,rewrite 层面的单测不能替代真实 steering。

## 2. 分层验证矩阵

### 2.1 层定义与矩阵主表

主表每行一层。`scripts/verify.sh --matrix --json` 只查询互通测试入口和覆盖缺口，不运行验证层；`execution: "none"` 不能作为测试通过的证据。

`scripts/verify.sh --profile=full --results=target/interop-results.json --json` 写入测试结果。随后用 `scripts/verify.sh --matrix --results=target/interop-results.json --json` 只读关联。`PASS` 要求该行所需的测试全部通过；`FAIL` 表示有测试失败，`SKIP` 表示跳过，`NOT-RUN` 表示没有足够的执行证据。提交、工作树、平台或指定版本与报告不匹配时按 `STALE` 处理。单行的实测状态与整个验证命令的退出状态是两个不同的判断。

`--crate=<name>` 只用于 `fast`。自动化调用验证命令时同时检查退出码和 JSON 的 `status`，失败时读取 `failed_layer`、`failed_step` 和 `error_code`，详细诊断见标准错误流。

| # | 层 | 复现命令 | 环境 | 参考资产 | 缺资产行为 |
|---|---|---|---|---|---|
| 1 | 快速回归 | `cargo nextest run -p xray-crypto -p xray-tls -p xray-reality -E 'not test(test_xray_rs_client)'` | 任意平台 | 无 | – |
| 2 | workspace 回归（CI 门禁） | `scripts/verify.sh --profile=fast`（ratchet + fmt + clippy/rustdoc `-D warnings` + fuzz harness 类型检查 + nextest 快车道）；单 crate 迭代加 `--crate` | Linux（主口径）；Windows 部分编译可跑 | 无 | – |
| 3 | 指定版本双向互通（发布前门禁） | `scripts/verify.sh --profile=full`（fast + `check-interop.sh --on-missing-asset=fail`）；吞吐变体手动 `--ignored` | Linux | pinned xray-core v26.11.9（`XRAY_CORE_BIN` 覆盖） | **fail loud**（`check-interop.sh` 启动期校验资产与版本，不静默跳过） |
| 4 | 真实资产对照 | geo：`--test geo_real_assets -- --ignored`；指纹金标重生成：`--test fingerprint_golden -- --ignored` | Linux | geo 资产（`GEO_ASSET_DIR` 覆盖）；金标随仓 | geo 资产缺失 → SKIP（计跳过）；金标重生成属维护动作 |
| 5 | 负例与 fuzz | malformed 负例与 fuzz harness 类型检查含于 #2；`cargo +nightly fuzz run <target> …`（fuzz/README） | Linux | nightly 工具链 + cargo-fuzz | 工具链缺失 → NOT-RUN |
| 6 | 真实透明网络 | `scripts/tproxy-steering.sh all` | Linux **特权**（root + CAP_SYS_ADMIN + CAP_NET_ADMIN + ip + nft/iptables） | 无（自带拓扑） | 前提缺失 → `all` 在前提检查处失败，层状态 NOT-RUN |
| 7 | 性能 | `--test perf_baseline` / `mux_interop` / `xhttp_interop` / `udp_perf` / `dns_perf` `-- --ignored` | Linux，release | xray-core（对照项） | 同 #3 |
| 8 | 长跑与资源 | `--test stress_soak`（10k / soak / fault_load / load_latency_decay 四用例，末者为报告型延迟分布）`-- --ignored`；memory_profile（dhat feature） | Linux，release | 无 / dhat | – |
| 9 | 外部环境冒烟 | NOT-RUN（当前树无此外部冒烟入口） | 有外部 SOCKS5 代理与 REALITY 端点的环境 | 外部代理（10808 / 10443） | 前提缺失 → NOT-RUN |

外部 SOCKS5 代理类用例归层 9，与「无外部环境」的 NOT-RUN 语义绑定。

`scripts/verify.sh --profile=ci` 是本地 Linux 扩展门禁：运行 `fast`、`run_script_tests`、`run_nextest_linux_standalone` 与 `run_compose_config` 四部分，共享命令定义在 `scripts/test-groups.sh`。缺少 Linux、python3 或 Docker Compose 时该门禁失败，不记为跳过。`--reuse-fast` 只复用本机 `fast` 工作区证据，`ci`、`full` 与发布门禁不复用。

### 2.2 状态语义（矩阵通用）

- **PASS**：该层命令实跑通过。
- **SKIP**：具备运行条件但未纳入本次运行（如金标重生成属维护动作），原因入列。
- **NOT-RUN**：前置不满足（特权/工具链/外部环境），原因入列。
- **FAIL 不常驻**：失败即修复；修复后重跑该层回到 PASS。
- 运行结果不进文档，由命令在验证时产生。

### 2.3 门禁分离

- **日常反馈**：`.github/workflows/checks.yml` 在拉取请求和 `main` 分支推送时运行；Linux 运行 `scripts/verify.sh --profile=ci`，Windows 原生运行 `run_nextest_fast`。工作流只有只读权限，不使用 secrets，不发布产物，不计作发布门禁。
- **发布 CI 门禁**：`.github/workflows/ci.yml` 保持手动验证、`main` 发布准备提交和未复用候选包的版本标签触发，执行跨平台与发布验证；Linux 快门复用 `scripts/verify.sh --profile=ci`，不改变原有范围与触发。手动验证不发布，发布层由本地 `scripts/verify.sh --profile=full` 和 `--profile=release` 执行。
- **发布前门禁**：层 3，即 `scripts/verify.sh --profile=full`。pinned 资产缺失、版本不符、设置外部对端地址或 `XRAY_BIN` 与 `XRAY_CORE_BIN` 不一致时 **fail loud**——静默跳过会掩盖互通缺口；本地探索可用 `check-interop.sh --on-missing-asset=skip|not-run`，输出显式标记为 exploratory。
- **本地可选**：层 4–9，各自定义前置；`#[ignore]` 用例默认跳过。
- 平台注记：Windows 口径为「编译可跑 + 部分语义缺口」（仅 Ctrl+C 生效、无进程矩阵），在层 2 行内注明，不另立层。

## 3. TPROXY steering 脚手架

### 3.1 落点与形态

- **`scripts/tproxy-steering.sh`**：`all` 与失败的 `setup` 在退出时清理；独立 `setup` 成功后保留环境，按输出的 `XRS_STEER_DIR` 依次执行 `verify` 和 `cleanup`。`--tool nft|iptables` 缺省 nft，iptables 为等价翻译变体：mangle PREROUTING TPROXY / nat REDIRECT / `ip rule`/`ip route` 同构。
- **前提与跳过语义**：`all` 在非 root 或缺少 `ip`、nft/iptables 时直接报错退出，矩阵记 NOT-RUN；`dry-run` 在无特权环境只打印命令与拓扑，不建资源。
- **驱动输出契约**：全臂 PASS → exit 0；任一臂 FAIL 带逐臂原因 → exit 1。
- `dry-run`：打印全部将执行的命令与拓扑说明，不建任何资源——无特权环境审阅脚本逻辑用。

### 3.2 拓扑与六臂组合

三命名空间转发：destination 独立 netns，网关只路由、不持有目的地地址。

```text
netns: client ──veth── gw ──veth── dest
  dest: tcp/udp echo 绑 198.18.0.10:80 与 [fd00:78::10]:80（原目的地）
  gw:   XUN（dokodemo followRedirect tproxy :12345 v4 / :12346 v6，redirect :12347）
        nftables/iptables 规则只装在 gw netns 内，且只匹配 client 侧入接口（iif）
        FORWARD 守卫：client 侧流量仅放行对照端口 9999
  client: 默认路由指向 gw
```

| 臂 | 流量 | 断言 |
|---|---|---|
| TPROXY v4 × {TCP, UDP} | client → 198.18.0.10:80（被 TPROXY 拦到 :12345） | 往返一致；rs 侧原目的地为 198.18.0.10:80 |
| TPROXY v6 × {TCP, UDP} | client → [fd00:78::10]:80（被 TPROXY 拦到 :12346） | 同上 |
| 无 steering 对照 | client → 198.18.0.10:9999（echo 第二监听，FORWARD 唯一放行端口） | 直达 echo 往返一致（证明转发面本身健康，排除假阳性） |
| REDIRECT TCP（v4） | client → 198.18.0.10:8080（nat REDIRECT → :12347，dokodemo redirect 实例） | 往返一致（SO_ORIGINAL_DST 提取路径的真实驱动） |

- **steered 臂只能经拦截通过**：FORWARD 守卫丢弃 client 侧到其它端口的流量——steered 臂无拦截即无通路，不可能经「本地直连」假阳性通过（不虚假通过）。
- **UDP 身份证明**：UDP 臂使用已连接 socket，内核丢弃源地址非原目的地的回包——回包源地址 == 原目的地即 FakeUDP 以原目的地身份回包的证明。
- **rs 自发流量豁免**：规则全部限定 client 侧 iif；gw netns 内 rs 拨 echo 走 OUTPUT，不经 PREROUTING 匹配——拓扑级天然豁免。
- **清理 = 删命名空间**：规则全部装在 gw netns 内，`ip netns del` 后随命名空间消亡，宿主零残留。
- 端口使用全部位于 netns 内，与宿主端口分配表（common/README）无交集。
- gw–dest 链路地址段 198.18.0.0/15 位于 freedom 默认私有段黑洞规则内，rs 出站配置须经 finalRules 显式放行。

### 3.3 无特权环境的行为

无特权环境（无 `CAP_SYS_ADMIN`、无 nft/iptables）不可实跑：层 6 状态 NOT-RUN，`scripts/tproxy-steering.sh all` 在前提检查处失败；`dry-run` 输出全部命令与拓扑供审阅。真实六臂在特权 Linux 主机上由层 6 命令产生。透明网关部署路径独立成篇。

## 4. 非目标与范围控制

- 特权操作仅限脚本创建的 netns 内，不动宿主网络（唯一宿主侧动作：`/var/run/netns` 下注册命名空间，删除即回滚）。
- 不实现 SO_MARK 配置面；豁免由拓扑 iif 限定承担。
- 不新增协议面与生产代码：本设计是纯验证/脚手架。
- eBPF 不在本设计范围；IPv6 steering 的内核要求（`ip -6 rule`/local 表）在脚本内与 v4 同构处理，不单列平台矩阵。
- fuzz 延长运行时间、fuzz 新目标不在本设计范围：优先往返性质与参考实现差分，非时长。

## 5. 设计决策

| # | 事项 | 决策 | 理由 |
|---|---|---|---|
| 1 | 脚手架落点 | `scripts/tproxy-steering.sh`（子命令 + dry-run + trap 清理） | 一键复现；默认门禁零负担 |
| 2 | 无特权跳过语义 | `all` 在前提检查处失败，层状态记 NOT-RUN；`dry-run` 供无特权审阅；不用 exit-0 假装通过 | exit-0 是虚假通过 |
| 3 | 防火墙工具面 | nft 为主，iptables 等价变体，`--tool` 显式选择 | 部署侧常直接手写 iptables，等价规则便于对照 |
| 4 | 矩阵状态语义 | PASS / SKIP / NOT-RUN 三态 + 原因；FAIL 不常驻（失败即修） | 运行结果不进文档 |
| 5 | 门禁资产策略 | pinned xray-core 不入仓，互通层缺资产 **fail loud**；可选层缺资产 skip 计数；获取方式写入矩阵行 | 缺少资产不得虚假通过 |
| 6 | steering 组合 | TPROXY v4/v6 × TCP/UDP 四臂 + 无 steering 对照臂 + REDIRECT TCP 臂；UDP 回包源断言（FakeUDP 身份证明）；豁免由 iif 拓扑限定 | 三命名空间转发 + FORWARD 守卫使 steered 臂只能经拦截通过 |
