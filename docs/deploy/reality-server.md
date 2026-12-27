# REALITY 服务端部署路径

按本文从零到「校验通过、服务托管、上线验证」部署一个 REALITY 服务端。工具分工：`genkey`/`genconfig` 只负责生成；`validate` 只做静态校验（复刻 xray-core 的启动检查）；运行期行为用 `/readyz` 或端口探测验证。生成与校验不证明网络可达性，每节验证通过后再进入下一节。

## 1. 前提

- Linux x86_64 / aarch64；监听端口未被占用且防火墙放行。随附 systemd 模板以非 root 专用用户运行且不授予 capabilities，本文统一使用非特权端口 `8443`；优先选择 `>=1024` 端口。若必须监听 443，使用端口转发或反向代理，或由部署者显式授予绑定低端口能力，不修改默认模板权限。
- 一个真实的 TLS 站点作为伪装目标（`dest`）：REALITY 握手会真实连到它，选与你的证书用途无关但稳定可达的站点（本文用 `addons.mozilla.org:443` 示范）。`dest` 的主机名必须出现在 `serverNames`。
- 二进制来源：`cargo build --release -p xray-bin`（产物 `target/release/xun`）或发布产物。本文所有命令假设 `xun` 在 PATH 或使用其绝对路径。Windows 与 macOS 可直接运行发布二进制并使用同一配置；systemd 托管步骤仅适用于使用 systemd 的 Linux。

## 2. 生成密钥与配置

### 路径 A：`genconfig` 一键生成（推荐）

```console
$ xun genconfig --port 8443 --dest addons.mozilla.org:443 \
    --server-names addons.mozilla.org \
    --with-client --server-addr server.example.com \
    --output server.json
```

将 `server.example.com` 替换为实际服务器地址。`--output server.json` 落盘服务端配置，并同时生成 `server-client.json`（配套客户端配置）与分享链接。要点：

- 密钥、UUID、shortId 全部自动生成；输出汇总里 `Private Key` 只进服务端配置，`Public Key` 进客户端配置。**只有 Public Key 可外发。** 指定 `--output` 时汇总默认**脱敏**私钥（文件才是权威副本），无需抄写终端输出。
- 含私钥的输出在 Unix 上新建或通过 `--force`/交互确认覆盖后均收紧为 `0600`；Windows 继承父目录 ACL，生成时打印警告。非交互覆盖既有输出需显式加 `--force`，交互向导覆盖时请求确认。写入前检查目标路径，采用同目录临时文件与 hard link 备份替换：单文件替换原子，多文件任一失败时尽力回滚已写入目标，不承诺跨文件事务。
- `--public-port` 只影响分享链接与客户端配置中的端口（缺省等于 `--port`）；部署在端口转发或容器后、对外端口与监听端口不同时传入外部端口，服务端配置仍监听 `--port`。
- 交互式 `xun genconfig -i` 确认保存后再选择输出路径；取消不留下文件，覆盖既有路径时请求确认。
- `--private-key-file <path>`（`-` 为 stdin）复用已有密钥，避免密钥进入 shell 历史与进程列表；`--private-key <key>` 可用但会打印同样警告。
- `--dest` 省略时从内置可审计站点池随机选取；生产建议显式指定。

开启后量子（`--post-quantum`）时另需注意：

- `--post-quantum` 追加 ML-DSA-65 seed，需客户端支持 xray-core v25 及以上的语义。
- 分享链接携带与客户端配置 `mldsa65Verify` 同源的 `pqv` 参数，值约 2.6 kB，链接总长约 2.8 kB。链接因此单行输出、不做硬折行，并提示二维码不可行；需要二维码时用 `--with-client` 的客户端配置 JSON。`--share-only` 只输出一行链接，适合管道与脚本。
- 导入前确认客户端能保留 `pqv`：v2rayN / v2rayNG / 3x-ui 支持；mihomo / Clash Meta 系、NekoBox、Nekoray、Hiddify、Marzban、subconverter 会丢弃该参数。服务端开启 ML-DSA-65 时这类客户端握手失败；可用 `xun import <链接>` 生成客户端配置。
- 服务端已上线、只需补发客户端链接时，用 `--mldsa65-seed-file <path>`（`-` 为 stdin）或 `--mldsa65-seed <seed>` 复用既有 seed；两者与 `--post-quantum` 互斥。公钥必须由服务端同一个 `mldsa65Seed` 派生，重新生成 seed 会使链接永久失配。

### 路径 B：`genkey` + 手写模板

```console
$ xun genkey
REALITY Keypair Generated:
─────────────────────────────────────────────
Private Key: <本机生成的值>
Public Key: <本机生成的值>
─────────────────────────────────────────────
```

以 `configs/server/reality.json` 为底稿替换 privateKey/UUID/shortId。已有私钥可经 `xun genkey --input-file key.txt`（`-` 为 stdin）从文件读入；`--input`/`-i` 可用但会打印密钥进入 shell 历史与进程列表的警告。字段 ↔ `genconfig` 选项对照：

| 配置字段 | genconfig 选项 | 说明 |
|---|---|---|
| `port` / `listen` | `--port` / `--listen` | 监听面；默认示例使用非特权端口 8443，对外端口不同时配合 `--public-port` |
| `settings.clients[].id` | `--uuid` | 仅接受标准 UUID（32 位十六进制，可写成 8-4-4-4-12 连字符形式）；自定义 ID 不由 `genconfig` 接受（分享链接与主流客户端不携带） |
| `realitySettings.dest` | `--dest` | 伪装目标 `host:port` |
| `realitySettings.serverNames` | `--server-names` | 逗号分隔 SNI 列表 |
| `realitySettings.privateKey` | `--private-key` / `--private-key-file` | 服务端私钥；推荐从文件/stdin 读入 |
| `realitySettings.shortIds` | `--short-ids` | 逗号分隔；含空串 = 允许无 shortId 客户端 |
| `realitySettings.mldsa65Seed` | `--post-quantum` / `--mldsa65-seed-file` / `--mldsa65-seed` | 后量子 REALITY；后两者复用既有 seed，与 `--post-quantum` 互斥 |
| 客户端面 `fingerprint`/`spiderX` | `--fingerprint` / `--spider-x` | 只影响客户端输出 |
| 客户端面端口 | `--public-port` | 分享链接与客户端配置使用的外部端口，缺省等于 `--port` |

## 3. 静态校验（升级前同样执行）

```console
$ xun -c server.json validate
Validating configuration: server.json
Configuration is valid
   Inbounds:  1
   Outbounds: 2
```

`validate` 复刻 xray-core 的启动校验语义：能过校验 = 能启动（端口占用等环境性错误除外）。失败时输出 `Issues`（含字段路径、原因与可选 hint）并返回非零退出码；`--json` 输出机器可读结果：通过为 `{"valid":true,"inbounds":N,"outbounds":M}`，失败为 `{"valid":false,"issues":[{path,message,hint}...]}`，并附 `warnings`/`info`。`--strict` 将警告提升为失败；`--compat` 附带与 xray-core 的兼容性差异分类报告。相关只读命令：

```console
$ xun -c server.json config show --json      # 默认归一化并脱敏敏感值
$ xun config diff old.json server.json --json  # 需已有 old.json；语义差异，有差异退出 1
```

注意两件事（core 对齐行为）：运行期与 `validate` 接受自定义短串 UUID（1–30 字节，按 SHA-1 派生），但 `genconfig --uuid` 与分享链接只接受标准 UUID；`realitySettings` 里的未知键不拒绝（dokodemo settings 才是严格模式）。

## 4. 部署布局与权限

XUN 的配置是单文件 JSON（密钥内嵌），无独立密钥文件：

```console
# useradd --system --user-group --no-create-home --shell /usr/sbin/nologin xun
# install -d -m 0750 -o root -g xun /etc/xun
# install -m 0640 -o root -g xun server.json /etc/xun/config.json
# install -m 0755 xun /usr/bin/xun
```

- 服务以专用系统用户运行；配置对组可读（`0640 root:xun`），私钥不全局可读。
- 日志走 stdout → journald（unit 默认）；如需文件，给 `xun` 用户单独可写目录并在 unit 加相应 `ReadWritePaths`。

## 5. systemd 服务管理

从 `xray-rs` 迁移时，保留旧二进制、`xray-rs.service` 和 `/etc/xray-rs/`。按 §4 创建新账户和目录，用 `/etc/xray-rs/config.json` 代替 `server.json` 安装副本，不改旧凭据权限。核对配置内的绝对路径，用 `runuser -u xun -- /usr/bin/xun -c /etc/xun/config.json validate` 确认新账户能读取配置。

启动新服务前执行 `systemctl disable --now xray-rs`，确认监听端口已释放。若 §6 验证失败，先执行 `systemctl disable --now xun`，再执行 `systemctl enable --now xray-rs` 并复查连接。

模板在 `configs/systemd/xun.service`，以非 root 专用用户运行且默认不授予 capabilities；优先在配置中监听非特权端口。hardening 集已配好，**模板未经 systemd 实载验证，启用前先执行 `systemd-analyze verify`**：

```console
# install -m 644 configs/systemd/xun.service /etc/systemd/system/xun.service
# systemd-analyze verify /etc/systemd/system/xun.service
# systemctl daemon-reload
# systemctl enable --now xun
# systemctl status xun
```

语义要点：

- `systemctl stop/restart` 发 SIGTERM → XUN 优雅排空（`shutdownGracePeriod` 默认 15s）后退出 0；超期强退退出码 2。unit 的 `TimeoutStopSec=20` 必须覆盖排空窗口，改配置键时同步改它。
- unit 不配置 `ExecReload`；SIGHUP 只记录一条 WARN 日志并忽略，不重载配置。修改配置后必须 `systemctl restart xun`。
- 一机多实例：按模板头注释复制为 `xun@.service` 并用 `%i` 实例化。
- 透明网关场景的 unit 变体（`CAP_NET_ADMIN`）属透明网关部署路径，不在本文。

## 6. 上线验证

### 6.1 服务健康：`/readyz` 或端口探测（二选一）

配置了 `api.listen`（建议仅回环）时：

```console
$ curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:10085/readyz
200
```

`200` = ready；排空期（停机中）`503`；api 未配置时不可用，此时用监听端口探测替代：

```console
$ timeout 2 bash -c '</dev/tcp/127.0.0.1/8443' && echo reachable
reachable
```

配置了 `api.listen` 时还可在本机查询运行状态：

```console
$ xun -c server.json status
$ xun -c server.json status --json
```

`status` 读取 `GET /status`（与 stats 端点相同的 Bearer 鉴权，`api.token` 不会输出），只连接回环 `api.listen` 并拒绝非回环地址。`connections` 报告活动与累计连接数；`statistics` 只汇总已结束中继的 inbound 维度流量（活动中继不计，outbound/user 不重复累计）。

### 6.2 受控客户端真实往返

用 §2 路径 A 产出的 `server-client.json`（或分享链接导入任一客户端）发起一次真实请求；服务端与客户端同机演示：

```console
$ xun -c server-client.json run &
$ curl --socks5-hostname 127.0.0.1:10808 -o /dev/null -w "HTTP %{http_code}, %{size_download} bytes\n" https://www.iana.org/
HTTP 200, 6253 bytes
```

客户端日志确认握手成功时形如：

```text
INFO xray_proxy::handler::reality::outbound: [REALITY-OUT] Connecting to server: 127.0.0.1:8443
INFO xray_proxy::handler::reality::outbound: [REALITY-OUT] Handshake successful (key share group 0x11ec)
```

三件事齐全即上线验证通过：健康探测非 5xx、真实请求 200、服务端日志出现 `vless-reality-in` 入站连接记录。

## 7. 失败定位

启动失败时 XUN 以非零退出并给出单一明确错误：

```text
# 端口被占
Error: server error: connection error: failed to bind to 0.0.0.0:8443: bind failed: Address already in use (os error 98)
```

先运行只读诊断汇总环境、权限、依赖与配置有效性（`--json` 机器可读；存在 error 或配置无效时非零退出）：

```console
$ xun -c server.json doctor
$ xun -c server.json doctor --json
```

运行期失败看结构化日志字段：`stage`（config / listener-limit / handshake-fallback / dns / route / dial / relay / shutdown）与 `error_class`（refused / timeout / unreachable / tls-auth / dns-fail / no-route / limit / internal）。速查：

| 现象 | 常见 stage / class | 部署者动作 |
|---|---|---|
| 客户端握手失败、日志见 tls-auth | handshake-fallback / tls-auth | 客户端 publicKey/shortId/SNI 与服务端不一致；时间偏差超 `maxTimeDiff` |
| 目标站连不通、日志见 dial refused/timeout | dial / refused,timeout | 服务端出站网络问题；检查服务端到 `dest` 及目标站点的连通性 |
| 完全无监听 | listener-limit / limit | 端口占用或权限不足（`<1024` 需显式授权；优先改用非特权端口） |
| 配置改完起不来 | config / internal | 先 `validate`，按错误消息修 |

## 8. 升级与回滚

```console
# 备份（时间戳副本；保留最近 N 份即轮换）
# install -m 0600 /etc/xun/config.json /etc/xun/config.json.bak-$(date +%Y%m%d%H%M%S)
# 备份副本含私钥，须保持 0600

# 升级前：新二进制校验旧配置（不匹配的配置面会在这一步暴露）
# /opt/xun-new -c /etc/xun/config.json validate
# 比较新旧配置语义差异（两份文件需已存在；脱敏输出，有差异退出 1）
# /opt/xun-new config diff /etc/xun/config.json.new /etc/xun/config.json --json

# 从源码构建升级包时锁定依赖（Cargo.lock 入库，构建可复现）
# cargo build --release --locked

# 替换二进制并重启（SIGTERM 优雅排空）
# install -m 0755 xun-new /usr/bin/xun && systemctl restart xun

# 升级后：重跑 §6.1 健康探测 + §6.2 真实往返
```

回滚步骤为换回旧二进制、`systemctl restart`、重跑 §6 验证；配置回滚为以 `0640 root:xun` 恢复最近备份、validate、restart。**先验证后清理**：旧二进制保留到升级验证通过再删。

## 9. 密钥轮换与退役

XUN 配置是单文件 JSON（密钥内嵌），没有独立的轮换命令；轮换依次为：生成新钥、换配置、验证、重启。

```console
# 1) 生成新钥（或从文件导入已有私钥，公钥自动派生）
# xun genkey
# 或：xun genkey --input-file new-priv.txt   （new-priv.txt 建议 0600，用后删除）

# 2) 用新钥重新生成配置（非交互；仅传 --port 与 --private-key-file 即跳过交互模式）
# xun genconfig -o /tmp/config.json.new -p 8443 --private-key-file new-priv.txt
# 非交互覆盖既有文件加 --force（交互则确认覆盖）；Unix 输出收紧为 0600；终端汇总自动脱敏私钥（文件为权威副本）

# 3) 校验新配置，通过后原位替换并重启
# xun --config /tmp/config.json.new validate
# install -m 0640 -o root -g xun /tmp/config.json.new /etc/xun/config.json && systemctl restart xun

# 4) 客户端同步：REALITY publicKey 随私钥变化，客户端配置必须同批更新（两侧同窗切换）。
#    保留 UUID/shortId 可只轮 REALITY 密钥（genconfig 传 --uuid/--short-ids 旧值），
#    客户端只需换 publicKey。`--uuid` 只接受标准 UUID。

# 5) 退役旧钥：从配置移除并重启后即失效；含密钥的旧配置与备份一并清理，
#    不要留在可被其他用户读取的位置。
```

注意：

- 换钥窗口内旧客户端握手失败走回落（行为同任何认证失败），不是服务故障；确认所有客户端已切换后再退役旧钥。
- 备份与退役文件含私钥，保持 0600；Windows 同样受父目录 ACL 约束。

## 10. 不在本文范围

- 客户端/网关侧接入：属常规代理网关部署路径。
- 透明网关：属透明网关部署路径。
- 多用户流量统计/stats 面：配置 `api` 块启用（HTTP/1.1 JSON 端点、`/status` 与 gRPC StatsService 兼容面；本机可用 `xun -c server.json status` 查询，`--json` 输出机器可读结果）。
- 本文的 systemd 托管命令只适用于使用 systemd 的 Linux 主机；Windows/macOS 直接运行发布二进制，停止用 Ctrl+C（Windows 其余信号不支持），升级回滚同样保留旧二进制与配置备份。
