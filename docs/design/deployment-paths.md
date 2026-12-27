# 三场景部署路径


## 1. 可复用工具面

部署路径由既有工具组合而成，不引入部署自动化。工具分工与能力边界：

| 工具 | 能证明什么 | 不能证明什么 |
|---|---|---|
| `genkey` | 生成/导入 X25519 密钥对（base64 变体归一、生成期钳位） | 不写配置；不校验远端可达性 |
| `genconfig` | 一键服务端配置 + `--with-client` 客户端配置/分享链接（uuid/dest/shortIds/fingerprint/spiderX/cipherPreference/post-quantum；链接含 `pqv`；非交互覆盖需 `--force`，交互确认覆盖） | 生成的 dest/serverNames 不保证可用（需部署者按网络环境复核） |
| `validate` | 静态校验，复刻 xray-core 的启动语义（编译期拒绝项全部前置）；`--json` 机器可读，`--strict` 将警告视为失败，`--compat` 附加兼容性差异分类 | 不探端口占用、不探 DNS、不探防火墙 |
| `config show` / `config diff` | 默认归一化并脱敏查看配置；比较两份配置的语义差异（对象键序忽略，数组顺序敏感；有差异退出 1） | 不修改配置；不验证运行期可达性 |
| `doctor` | 只读汇总环境、权限、依赖、配置有效性与无效选项（`--json` 机器可读，存在 error 或配置无效时非零退出） | 不修复配置、不修改主机 |
| `status` | 经 `-c` 配置查询本机回环 `api.listen` 的 `GET /status`（`--json` 机器可读，拒绝非回环地址） | 需服务运行且启用 `api.listen`；不提供远程管理 |
| `run` + `/readyz` | 排空期 503 可探；SIGTERM/SIGINT 优雅停机（默认 15s，退出码 0/2）；默认忽略 SIGHUP 并记录警告 | api 缺省关闭时 readyz 不可用——部署文档以端口探测替代 |
| 结构化日志 | 失败按 8 阶段 × 8 错误类别归档（`stage`/`error_class`/`inbound`/`peer`/`dest` 字段） | 不解释「为什么路由没走预期」（这是 explain 的职责） |
| `explain` | 本地决策重放：给定输入哪条出站、assumption/definitive、`--json` 机器可读 | 不探运行期网络（DNS 上行、防火墙） |
| `import` | 分享链接 → 客户端配置（经 `Config::compile()` 校验；既有输出需 `--force`） | 不验证服务端可达性；链接未携带的参数不会补全 |
| `scripts/tproxy-steering.sh` | 隔离环境真实 TPROXY/REDIRECT 六臂验证 + dry-run | 是验证工具，不是部署自动化（验证与部署分工） |

## 2. 三条部署路径

路径文档面向操作者（中文），与本文配套。每篇按同一骨架：前提、生成、校验、启动、上线验证、失败定位、升级/回滚。

### 2.1 REALITY 服务端

- **前提**：Linux（x86_64/aarch64）、公网可达端口、SNI/dest 选择原则（指向真实 TLS 站点、与证书主机名一致）；默认托管使用非 root 专用用户与非特权端口（如 8443），不为低端口提高默认权限。
- **生成**：`genconfig` 一键（`--with-client` 同时产出客户端配置与分享链接；`--public-port` 区分监听端口与对外端口；`--post-quantum` 可选，链接带 `pqv`；`--mldsa65-seed-file` 复用既有 seed；非交互覆盖需 `--force`，交互确认覆盖）；或 `genkey` + 手写模板（`configs/server/reality.json`）。
- **校验**：`validate`（支持 `--json`、`--strict`、`--compat`）；错误配置给出字段路径与原因；`config show`/`config diff` 脱敏查看与语义比较；`doctor` 汇总环境、权限、依赖与无效选项。
- **布局与权限**：`/etc/xun/config.json`（密钥内嵌单文件——XUN 配置面为单 `-c` 文件，无独立密钥文件）；专用系统用户 + `0640 root:xun`；日志到 journald（unit 默认）或文件。
- **服务管理**：systemd unit 模板（§3.2）；`systemctl restart` 即 SIGTERM 优雅停机（排空语义）；SIGHUP 仅 warn 忽略，不重载配置。
- **上线验证**：配置 `api.listen`（仅回环）时 `curl /readyz`（豁免鉴权）与 `xun status`（查询 `/status`）；未配置时 TCP 端口探测替代；受控客户端（genconfig 产出的客户端配置）完成一次真实往返。
- **升级/回滚**：升级前新二进制 `validate` 旧配置并可用 `config diff` 比较配置；升级后 readyz/status/端口探测；失败回滚为换回旧二进制并重启；配置变更前时间戳备份。Windows/macOS 直接运行二进制并以 Ctrl+C/进程停止，保留旧二进制与配置备份完成同样回滚。

### 2.2 常规代理网关

- **最小配置**：依次为 socks + http 双入站、路由（代理/直连两规则）、freedom/vless 出站、DNS 最小（含 sniffing 组合的最小可用形态）。
- **本地应用接入**：`http_proxy`/`https_proxy` 环境变量、应用内 socks5 配置两方式。
- **路径分别验证**：代理路径 curl 走隧道观测出口 IP；直连路径以路由规则命中 direct；两条都用 `explain --to`（人类文本 + `--json`）复核选路与 assumption。
- **失败可解释**：日志 `stage`/`error_class` 字段速查表（错误类别 → 部署者动作）；explain 对「路由不符合预期」的本地重放步骤。

### 2.3 Linux 透明网关

- **前提与权限**：root 或 `CAP_NET_ADMIN` 最小集（`IP_TRANSPARENT`/TPROXY 需要）；支持组合为 TPROXY v4/v6 各覆盖 TCP/UDP，另加 REDIRECT TCP（UDP+REDIRECT 编译期拒绝）；IPv6 与 v4 同构。
- **流量转向**：生产规则以 `scripts/tproxy-steering.sh` 的规则集为同构来源（nft 为主、iptables 等价翻译）：`iif` 限定客户端侧接口、fwmark 1 → table 100（local default dev lo）v4+v6、REDIRECT 仅 nat/TCP。
- **自身豁免**：XUN 无 `SO_MARK` 配置面——豁免由拓扑承担（规则限 `iif`，XUN 自发流量走 OUTPUT 不经 PREROUTING）；文档明确「不要把规则装到 OUTPUT」，并给多接口环境的最小豁免写法。
- **DNS 面**：嗅探域名恢复（SNI/Host）为默认路径；FakeDNS/DoH 组合可用，透明网关下 FakeUDP 的回程前提在文档中标注。
- **回程**：`ip rule`/`ip -6 rule` + local table；**清理与回滚清单**：规则删除逐条命令（与安装一一对应）+ `ip rule`/table 撤除顺序。
- **验证**：隔离环境用 `scripts/tproxy-steering.sh` 六臂（真实路径与中断恢复）；生产规则与脚手架规则的差异点（接口名/端口/网段参数化）逐条对照表。
- **明确不支持/未验证**：eBPF 转向（未实现）、UDP+REDIRECT、Windows/非 Linux。

## 3. 配置模板

### 3.1 configs/ 模板

- `configs/server/reality.json`：注释化参考模板（`loglevel: warning`、字段逐条注释指向 genconfig 等价项）。
- `configs/gateway/proxy-minimal.json`（常规网关最小配置）与 `configs/gateway/tproxy-minimal.json`（透明入站最小模板）：模板默认不带 finalRules——freedom 私网黑洞是防环生产默认；隔离实验的放行规则属于脚手架，finalRules 指南在部署文档而非模板内。
- 端口沿用宿主分配惯例并在 `configs/README.md` 表登记（与 `crates/xray-bin/tests/common/README.md` 测试端口分配表无交集）。

### 3.2 systemd unit 模板

- `configs/systemd/xun.service`：非 root `User=`/`Group=`、默认不授予 capabilities、`ExecStart=/usr/bin/xun -c /etc/xun/config.json run`（实例化可改为 `%i` 路径）、`Restart=on-failure`、`ExecReload=` 不启用；模板优先配合非特权端口（>=1024）使用，绑定 443 需部署者显式授权而非提高默认权限。
- hardening 集：`NoNewPrivileges`、`ProtectSystem=strict` + `ReadOnlyPaths=/etc/xun`、`ProtectHome`、`PrivateTmp`、`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`；透明网关变体以注释行提供（`CapabilityBoundingSet=CAP_NET_ADMIN` + 去掉 `ProtectSystem=strict` 中与写日志冲突项）。
- 头部注释声明模板性质与需按环境调整的行；模板未经 systemd 实载运行，启用前先 `systemd-analyze verify`。

## 4. 非目标与范围控制

- **不引入部署自动化**：无安装脚本、无网络配置写命令——自动化写防火墙/路由与安全操作条款冲突，收益不抵风险；`scripts/tproxy-steering.sh` 保持验证工具定位。交互式 `genconfig -i` 只生成配置并在保存前确认，不修改主机。
- 诊断与机器可读输出复用现有配置编译与只读查询：`validate --json/--strict/--compat`、`config show/diff`、`doctor`、`status`、`explain` 与结构化日志均不写入配置、不改变运行行为，也不提供远程管理。
- 模板使用单个 `-c` 配置文件，不拆分密钥文件、不做多配置合并，不启用路由热重载。
- 本文的主机服务托管示例面向 Linux，不适用于 Windows 服务管理器。
- 部署文档不复制协议细节。
