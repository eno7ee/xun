# XUN · 巽 配置文件

本目录是配置模板与示例的登记处。**生产部署不要直接使用本目录任何文件**。模板里的凭据是仓库测试凭据（仅测试），生产用 `genkey`/`genconfig` 重新生成（见 `docs/deploy/reality-server.md`）。

## 目录结构

```
configs/
├── server/                  # 服务端
│   ├── reality.json         # REALITY 服务端参考模板（测试凭据；字段对照见部署文档）
│   └── reality-interop.json # 互通测试服务端（仅测试用）
├── client/                  # 客户端
│   ├── socks-reality.json   # SOCKS5 + REALITY 客户端（测试凭据）
│   └── interop.json         # 互通测试客户端（仅测试用）
├── gateway/                 # 网关模板
│   ├── proxy-minimal.json   # socks/http 最小网关（路由分流 + REALITY 出站）
│   └── tproxy-minimal.json  # Linux 透明网关最小配置（TPROXY v4/v6 + REDIRECT）
├── systemd/                 # systemd unit 模板（非 root、无 capabilities；启用前先 systemd-analyze verify）
│   └── xun.service
└── examples/                # 基础示例
    ├── basic.json           # 最简配置
    ├── vless.json           # VLESS 配置示例
    └── server-basic.json    # 基础服务端示例
```

三份部署文档与模板一一对应：

| 场景 | 文档 | 模板 |
|---|---|---|
| REALITY 服务端 | `docs/deploy/reality-server.md` | `configs/server/reality.json` + `configs/systemd/xun.service` |
| 常规代理网关 | `docs/deploy/proxy-gateway.md` | `configs/gateway/proxy-minimal.json` |
| Linux 透明网关 | `docs/deploy/tproxy-gateway.md` | `configs/gateway/tproxy-minimal.json` |

## 快速开始

服务端从生成到上线的完整流程见 `docs/deploy/reality-server.md`（`genconfig` 一键生成、静态校验、systemd 托管、上线验证）。最小路径：

```bash
xun genconfig -i -o server.json
xun -c server.json validate --strict --compat --json
xun -c server.json doctor
xun -c server.json run
```

- 监听端口优先使用非特权端口（示例 8443）；systemd 模板以非 root 专用用户运行且不授予 capabilities，不为绑定 443 提高默认权限。
- 覆盖既有输出时，非交互需 `--force`，交互向导确认覆盖；Unix 上新建或覆盖的输出均收紧为 `0600`，Windows 继承父目录 ACL 并打印警告。
- `config show`/`config diff` 用于脱敏查看与配置语义对比；`status` 仅查询本机回环 `api.listen`。

## 仓库测试凭据（仅测试）

以下凭据已公开在仓库里，**只用于本地测试**；生产部署必须用 `genkey`/`genconfig` 独立生成：

| 参数 | 值 |
|------|-----|
| 服务端私钥 | `4A7MbVgIOmE1OlGbZF7mhw6Sdp7t2lSBSpbFKm4R9mE` |
| 客户端公钥 | `ccqB1Q9JtE1GvJMS6AuhgqlblyZGeFgxY-T1gzDubC4` |
| UUID | `12345678-1234-1234-1234-123456789abc` |
| Short ID | `abcd1234` |
| SNI | `addons.mozilla.org` |

## 端口说明（模板缺省值）

| 服务 | 端口 | 配置文件 |
|------|------|----------|
| REALITY 服务端 | 10444（非特权） | `server/reality.json`、`client/socks-reality.json` 出站 |
| SOCKS5 网关入站 | 10808 | `gateway/proxy-minimal.json`、`client/socks-reality.json` |
| HTTP 网关入站 | 10810 | `gateway/proxy-minimal.json` |
| 透明入站（TPROXY v4/v6 + REDIRECT） | 12345 / 12346 / 12347 | `gateway/tproxy-minimal.json` |

与 `crates/xray-bin/tests/common/README.md` 的测试端口分配表无交集。
