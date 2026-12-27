# XUN · 巽

*Be the wind.*

XUN 是用 Rust 编写的 Xray REALITY 兼容代理，可作为客户端、服务端或代理网关运行。

[首次运行](#首次运行) · [部署场景](#部署场景) · [常见问题](#常见问题) · [文档索引](docs/00-overview.md)

## 获取与安装

### 下载公开发行产物

公开发行仓库为 `eno7ee/xun`：

- 二进制与校验文件：<https://github.com/eno7ee/xun/releases>，产物包括 `linux-x86_64`、`linux-aarch64`、`macos-aarch64` 与 `windows-x86_64.exe`
- 容器镜像：`ghcr.io/eno7ee/xun`

按系统和架构下载二进制及同名 `.sha256` 文件，按[各平台校验步骤](INSTALL.md)核对摘要后再运行。不同版本的命令可能不同，用 `xun --version` 和 `xun --help` 核对本机版本与可用命令。

### 源码构建

```sh
cargo build --locked --release -p xray-bin
./target/release/xun --version
```

在仓库根目录执行，Rust 版本由 `rust-toolchain.toml` 指定。仅运行程序不需要安装 Git 钩子。

## 首次运行

以下命令假设 `xun` 已在 `PATH` 中；从源码构建后把 `xun` 替换为 `./target/release/xun`。已有配置时跳过 `init`，将 `config.json` 换成实际路径。

```sh
xun -c config.json init
xun -c config.json validate
xun -c config.json doctor
xun -c config.json run
```

`init` 需要交互终端，可导入分享链接或生成服务端与配套客户端配置。保存前检查配置，不覆盖已有文件，也不会自动启动服务。若选择启用本机管理 API，启动后可在另一终端执行 `xun -c config.json status`；默认生成的配置不启用管理接口。

只生成服务端配置也可用 `xun genconfig -i -o config.json`。交互向导收集端口、伪装目标与服务器地址，并在保存前确认；取消不写文件。覆盖已有输出时，非交互需加 `--force`，交互向导确认覆盖。Unix 上新建或覆盖的输出均收紧为 `0600`；Windows 继承父目录 ACL 并打印警告；`--public-port` 用于指定客户端实际连接的端口。

## 管理与诊断

```sh
xun -c config.json validate --json
xun -c config.json validate --strict --compat
xun -c config.json config show --json
xun config diff old.json config.json --impact --json-v1
xun -c config.json doctor
xun -c config.json explain --to example.com:443
```

- `config show` 是磁盘配置的静态预览，不代表运行状态。请检查 `valid` 和告警。
- 用 `xun config diff old.json config.json --json` 比较两份配置。退出码：`0` 相同，`1` 有差异，`2` 读取、解析或校验失败。
- 运行实例已启用回环地址上的 `api.listen` 时，用 `xun -c config.json status` 查询运行状态。默认生成的配置不启用管理接口。
- 默认修改配置后需重启。Unix 可选择下述路由热重载模式。
- 仓库 `configs/` 中的模板使用公开测试凭据，生产部署不要直接使用；配置生成与部署流程见 [configs/README.md](configs/README.md) 与部署场景链接。

### 判断配置改动是否需要重启

将上次成功应用的配置保存为 `old.json`。`config diff --impact` 只比较文件，不联系服务、不应用变更。自动部署时检查总体 `impact`，不要只看退出码：

| `impact` | 操作 |
|---|---|
| `unchanged` | 无需应用 |
| `reloadable` | 先确认实例已启用路由热重载，否则需要重启 |
| `restart_required` | 校验后重启，不能只发送 SIGHUP |
| `invalid` 或 `unknown` | 停止部署，检查配置和文件访问权限 |

`equal` 比较的是归一化后的配置。重载会检查原始 JSON 中的非路由部分和 `routing.geoAssetDir`。例如，显式补写原本省略的默认值，即使 `equal` 为 `true`，也可能需要重启。

### 路由热重载（Unix）

`xun capabilities --json` 的 `reload` 描述平台能力。要确认运行实例是否启用，用 `xun -c config.json status --json-v1` 查看 `config_state.reload_enabled`。`disk_matches_runtime` 和 `restart_required` 反映服务端启动路径上的文件与生效快照的差异。`null` 代表无法判断，不代表一致。

用 `xun -c config.json run --reload-on-hup` 启动。修改同一文件并执行 `xun -c config.json validate`，确认通过后向该实例发送 `kill -HUP <PID>`。建议先写临时文件，再原子替换。信号发送成功不代表应用成功；查看日志或 `status` 的 `routing_reloads` 和 `routing_reload_failures` 计数。

仅 `routing` 中的规则、均衡器和域名策略可切换。新决策使用新规则，已有转发不迁移，轮询游标重置。读取、解析、编译失败或同时修改 `geoAssetDir`、其他顶层配置时整次拒绝，继续使用上一次成功的规则。若磁盘配置无法解析，使用保留了原管理接口配置的备份执行 `xun -c config.json.bak status`。恢复旧文件并再次发送信号即可回退。未开启时 SIGHUP 只记录警告。

### 编辑器与自动化

```sh
xun config schema > xun.schema.json
xun capabilities --json
xun capabilities --command 'config diff' --json
xun capabilities --command validate --json-v1
xun version --json
xun -c config.json validate --json-v1
```

在编辑器中把配置文件关联到生成的 Schema。部署前仍需执行 `validate`，例如确认路由引用的出站实际存在。

`capabilities` 列出当前二进制的命令、入站、出站和传输名称，不表示任意组合都可用或实例已启用。`--command` 不读取配置或执行所查询的命令。嵌套命令名需作为一个参数传入，例如 `'config diff'`。

查询结果中，`path` 是目标命令，`arguments` 给出参数类型、默认值和必填标记，`subcommands` 列出子命令，`supports_json_v1` 表示目标命令是否支持版本化输出。`effects` 描述命令可能产生的副作用及运行条件，`exit_codes` 解释退出码。未知命令退出码为 `2`，在 `--json-v1` 下返回 `error_code: "unknown_command"`。

`--json-v1` 适用于 `version`、`capabilities`、`validate`、`config show`、`config diff`、`doctor`、`explain`、`status`。保留命令数据并提供 `schema_version`、`command`、`ok` 和失败时的 `error_code`。例如 `config_read` 表示读取失败，`config_parse` 表示解析失败。`ok` 表示命令执行结果；预览时仍检查 `valid`，比较时检查 `equal`。已有脚本可继续使用原 `--json`。

定位问题时，先看 `validate` 的 `issues`、`warnings` 或 `doctor` 的 `checks`。按 `code` 分类，用 `path` 定位并查看 `hint`；JSON 解析错误还可根据 `line` 和 `column` 查找出错位置。

## 部署场景

- REALITY 服务端：完整生成、校验、systemd 托管与上线验证见 [docs/deploy/reality-server.md](docs/deploy/reality-server.md)，模板为 `configs/server/reality.json` 与 `configs/systemd/xun.service`
- 常规代理网关（SOCKS/HTTP 入站与分流）：见 [docs/deploy/proxy-gateway.md](docs/deploy/proxy-gateway.md)，模板为 `configs/gateway/proxy-minimal.json`
- Linux 透明网关（TPROXY 与 REDIRECT）：见 [docs/deploy/tproxy-gateway.md](docs/deploy/tproxy-gateway.md)，模板为 `configs/gateway/tproxy-minimal.json`
- Docker Compose：见 [docs/deploy/container.md](docs/deploy/container.md) 与仓库根 `compose.yaml`
- 配置模板登记与示例目录：见 [configs/README.md](configs/README.md)

## 平台使用与回滚

| 场景 | 使用 | 回滚 |
|---|---|---|
| Linux | 下载或构建二进制；systemd 模板 `configs/systemd/xun.service` 以非 root 专用用户运行且不授予 capabilities，优先监听 `>=1024` 端口 | 保留旧二进制与配置备份；换回后 `validate` 并重启服务 |
| macOS | 使用 `macos-aarch64` 发布二进制，`chmod +x` 后前台运行；无随附服务模板 | 保留旧二进制与配置；换回后重新启动并验证 |
| Windows | 使用 `windows-x86_64.exe`，PowerShell 中运行；Ctrl+C 触发优雅停机，其余信号不支持 | 保留旧 exe 与配置；替换前先停进程，换回后重新启动并验证 |
| Docker | 使用仓库 `compose.yaml`；容器内监听 `8443`，生成配置时用 `--port 8443` 并设置对应外部端口的 `--public-port` | 保留旧镜像标签或摘要与配置；换回后校验并重建容器 |

升级前先备份当前二进制与 `config.json`，对新二进制运行 `--version` 与 `validate`，通过后再替换并重启；升级后验证失败则停止进程，恢复旧二进制与配置，重新校验并启动。配置变更需先通过 `validate`；容器中 SIGHUP 不重载配置，替换配置或镜像后用 `docker compose up -d --force-recreate` 重建。

## 常见问题

| 症状 | 动作 |
|---|---|
| `validate` 或 `config show` 报错、告警 | 按输出中的字段路径与提示修正 `config.json`；用 `validate --strict --compat` 检查警告与兼容差异，用 `config diff old.json config.json --json` 核对改动 |
| 启动失败，提示端口占用或权限不足 | 运行 `xun -c config.json doctor` 汇总环境、权限与配置问题；换空闲端口，优先使用 `>=1024` 端口，不为绑定 443 提高 systemd 模板权限 |
| 客户端握手失败，日志出现 `tls-auth` | 确认客户端使用与服务端配套的配置，检查两端系统时间。排障时不要公开私钥、令牌或分享链接 |
| 服务已运行但目标访问失败，日志为 `dial` 阶段的 `refused` 或 `timeout` | 检查服务端到 `dest` 伪装站点与目标站点的网络连通性、DNS 与出站配置；结合日志 `stage`、`error_class` 字段定位 |
| 实际选路与预期不符 | 用 `xun -c config.json explain --to example.com:443 --json` 核对 `--inbound`、`--network`、`--source` 假设、路由规则与默认出站 `outbounds[0]` |
| 连接被限 | 检查并发连接数，核对日志的 `stage=listener-limit` 和 `error_class=limit` |
| `status` 查询失败 | 确认 `config.json` 启用回环地址上的 `api.listen`（默认未启用）且 `api.token` 一致；用 `xun -c config.json status --json` 获取结构化结果 |
| 热重载未生效 | 核对启动参数 `--reload-on-hup`、改动范围和失败计数，详见[路由热重载](#路由热重载unix) |
| 容器内修改配置后行为不变 | 仓库 Compose 模板未启用热重载；先 `validate` 新配置，再执行 `docker compose up -d --force-recreate` 重建容器 |

## 开发与兼容性验证

本地验证需要 Python 3.11 或更高版本。首次克隆后用 `scripts/setup-hooks.sh` 安装项目钩子。运行 `scripts/verify.sh --doctor` 现场检查本机开发工具；`scripts/verify.sh --list` 只列出[各层验证](docs/design/verification-matrix.md)的命令与资产清单，不检查本机状态。

```sh
scripts/verify.sh --matrix --json
scripts/verify.sh --profile=fast
scripts/verify.sh --profile=ci
scripts/verify.sh --profile=full --results=target/interop-results.json --json
scripts/verify.sh --matrix --results=target/interop-results.json --json
```

`--matrix` 只读取[兼容性矩阵](docs/06-compatibility.md)，不执行测试。`ci` 是本地 Linux 扩展门禁。用 `full` 运行 `fast` 和互通测试并保存报告，再用 `--matrix --results=…` 查看各项实测结果。`STALE` 表示报告与当前环境或代码不匹配，不能作为通过依据。`full` 与发布门禁要求与兼容矩阵登记的固定版本一致的本地 xray-core。`--crate` 仅限 `fast`。日常 PR 与 main push 反馈使用独立工作流；发布流程仍使用 `ci.yml`。`--reuse-fast` 只复用本机 `fast` 证据，不用于 `ci`、`full` 或发布。

## 许可证

XUN 采用 MIT 许可证。运行 `xun --license` 查看完整声明。
