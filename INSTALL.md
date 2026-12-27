# XUN · 巽

*Be the wind.*

XUN 是一款使用 Rust 编写、兼容 Xray REALITY 的代理程序。本仓库用于分发可执行文件、容器镜像和部署模板。

## 下载与校验

从 [Releases](https://github.com/eno7ee/xun/releases) 选择版本，下载对应的二进制和同名 `.sha256` 文件（另附汇总 `checksums.txt`）。产物包括 `linux-x86_64`、`linux-aarch64`、`macos-aarch64` 与 `windows-x86_64.exe`。只运行来源与摘要核对通过的程序。以下命令中的版本号不含前缀 `v`。

Linux：

```sh
set -eu
read -r version
file="xun-${version}-linux-$(uname -m)"
sha256sum -c "$file.sha256"
chmod +x "$file"
"./$file" --version
```

macOS：

```sh
set -eu
read -r version
file="xun-${version}-macos-aarch64"
shasum -a 256 -c "$file.sha256"
chmod +x "$file"
"./$file" --version
```

Windows（PowerShell）：

```powershell
$version = Read-Host "version (without v)"
$file = "xun-$version-windows-x86_64.exe"
$expected = (Get-Content "$file.sha256" -Raw).Split()[0]
if ((Get-FileHash $file -Algorithm SHA256).Hash.ToLower() -ne $expected.ToLower()) { throw "sha256 mismatch" }
& ".\$file" --version
```

## 首次运行

将校验通过的文件重命名为 `xun`（Windows 为 `xun.exe`）。在下载目录执行以下命令，PowerShell 把 `./xun` 换成 `.\xun.exe`。先用 `./xun --help` 核对所下载版本提供的命令。已有配置时跳过 `init`，使用 Docker Compose 时直接按下方容器步骤操作。

```sh
./xun -c config.json init
./xun -c config.json validate
./xun -c config.json doctor
./xun -c config.json run
```

`init` 需要交互终端，可导入客户端分享链接或创建服务端和配套客户端配置。保存后不会自动启动。若选择启用本机管理接口，可在另一个终端执行 `./xun -c config.json status`。

| 症状 | 下一步 |
|---|---|
| 找不到配置 | `-c` 指向实际文件路径；相对路径从当前工作目录计算 |
| 校验通过但无法启动 | 查看 `doctor` 的权限与依赖提示，再检查 `run` 的监听错误和端口占用 |
| 无法查询状态 | 核对 `-c` 是否指向运行实例使用的配置，以及是否启用了回环地址上的 `api.listen`；查询失败不代表服务已停止 |

服务端配置用 `genconfig` 生成；覆盖已有输出时非交互加 `--force`，交互向导确认覆盖。Unix 上新建或覆盖的输出均收紧为 `0600`，供其他服务账号读取时再自行调整权限；Windows 继承父目录 ACL 并打印警告。`--public-port` 指定客户端实际连接的端口。

升级与回滚（Linux/macOS/Windows 通用）：替换前备份当前二进制与配置；先对新二进制运行 `--version` 与 `validate -c config.json`，通过后再替换并重启进程。升级后验证失败则停进程，恢复旧二进制与配置，`validate` 后重新启动。Windows 用 Ctrl+C 停止并等待排空，其余信号不支持；macOS 与公开仓库均不随附后台服务模板，Linux 自建 systemd unit 时应以非 root 用户运行且不授予 capabilities，优先使用非特权端口（如 `8443`），不要为绑定 443 提高默认权限。

XUN 采用 MIT 许可证。运行 `./xun --license` 或 `docker run --rm ghcr.io/eno7ee/xun:latest --license` 查看完整声明。再分发时请保留版权和许可声明。

## Docker Compose

以下示例假设二进制已复制或重命名为 `./xun`。在包含 `compose.yaml` 的目录中操作。容器内监听端口为 `8443`；生成服务端配置时使用 `--port 8443` 与 `--public-port 10443`，对应示例的 `XUN_PORT=127.0.0.1:10443`（按宿主机实际外部端口修改），`--public-port` 只影响分享链接与客户端配置。示例将配置生成到绝对路径 `$PWD/config.json` 并通过 `XUN_CONFIG` 只读挂载到 `/etc/xun/config.json`；生成文件默认权限为 `0600`，确保容器用户 `65532:65532` 可读，例如改为属组 `65532`、权限 `0640`。不要将凭据提交到仓库。

```sh
./xun genconfig -i --port 8443 --public-port 10443 --output "$PWD/config.json"

export XUN_CONFIG="$PWD/config.json"
export XUN_PORT=127.0.0.1:10443
docker compose pull
docker compose run --rm xun validate -c /etc/xun/config.json
docker compose up -d
docker compose logs --tail 50 xun
```

示例仅绑定本机。对外开放前检查鉴权和防火墙，明确设置 `XUN_PORT`；未设置新旧端口变量时，模板默认对外发布 TCP 443。生产环境建议用 `XUN_IMAGE` 指定 `ghcr.io/eno7ee/xun` 的版本标签或镜像摘要。镜像支持 Linux amd64 和 arm64，以非 root 用户运行并丢弃全部 capabilities。配置变更需重建容器，SIGHUP 不会重载配置。

从旧版迁移时，保留原配置和镜像摘要，先停止旧服务再切换，避免端口冲突。回滚时停止当前服务，恢复原配置与上一次的镜像标签或摘要，重新执行校验后重建容器（`docker compose up -d --force-recreate`）；`docker compose down` 不删除宿主机上的配置。
