# Docker 部署

普通 TCP 入站可用 Docker Compose v2 启动。`compose.yaml` 将宿主机的 TCP 443 映射到容器的 TCP 8443。配置中的入站应监听 `0.0.0.0:8443`，只监听容器内的 `127.0.0.1` 无法接收端口映射流量。模板不发布 UDP 或管理端口，也不设置透明代理所需的主机路由和特权。

## 选择镜像

- 从 GHCR 拉取：在仓库根目录运行 `docker compose pull`。默认镜像为 `ghcr.io/eno7ee/xun:latest`。私有包需先用具备包读取权限的账号登录 `docker login ghcr.io`。以包页面实际列出的标签为准，生产环境用 `XUN_IMAGE` 固定版本或 `@sha256:` 摘要。
- 从源码构建：在 Linux amd64 或 arm64 主机准备 Docker、Buildx、Compose v2、Rust 工具链、jq 和 Python 3。运行 `scripts/verify.sh --profile=container` 构建并测试本机架构的镜像。amd64 使用 `export XUN_IMAGE=xun:local-amd64`，arm64 使用 `export XUN_IMAGE=xun:local-arm64`，本地镜像无需拉取。

`Dockerfile` 只打包 `dist/<架构>/xun`，不在镜像中编译或生成密钥。镜像以 UID 和 GID `65532` 运行，不包含交互式 shell。Compose 丢弃全部 Linux capabilities，禁止提权，根文件系统只读。

## 配置与启动

先用 `genconfig` 在宿主机生成服务端配置。容器内监听端口固定为 `8443`；`--public-port` 填写客户端实际连接的宿主机外部端口（默认 Compose 映射为 443；更改 `XUN_PORT` 时同步改为对应外部端口），只影响分享链接与客户端配置，不改变服务端监听端口。非交互覆盖既有输出需加 `--force`，交互向导确认覆盖；Unix 上输出收紧为 `0600`。

```sh
./xun genconfig -i --port 8443 --public-port 443 --output config.json
```

Compose 优先使用 `XUN_IMAGE`、`XUN_CONFIG`、`XUN_PORT`，未设置或为空时分别回退到 `XRAY_IMAGE`、`XRAY_CONFIG`、`XRAY_PORT`。切换前用 `docker compose config` 核对镜像、挂载路径和端口，避免旧变量覆盖默认值。

默认读取宿主机 `./config.json`，也可设置 `XUN_CONFIG` 为已有文件的绝对路径。配置只读挂载到 `/etc/xun/config.json`。确保容器用户可读，例如在未启用用户命名空间重映射的 Linux 上使用属组 `65532` 和权限 `0640`。不要将私钥写进镜像、环境变量或版本库。额外的证书、路由数据等文件也须显式只读挂载，并在配置里使用容器内路径。

```sh
export XUN_CONFIG=/etc/xun/config.json
export XUN_PORT=127.0.0.1:10443
docker compose config --quiet
docker compose run --rm xun validate -c /etc/xun/config.json
docker compose up -d
docker compose ps
docker compose logs --tail 50 xun
```

示例只开放宿主机回环地址。对外服务时，确认客户端鉴权及防火墙规则后再将 `XUN_PORT` 改为 `443` 并重建容器。不要将未鉴权的 SOCKS 或 HTTP 代理暴露到公网。客户端使用宿主机的外部端口，而非容器内部端口。静态校验不证明网络可达，启动后还应通过实际客户端验证连接。

## 停机与回滚

从 `xray-rs` 迁移时，保留旧 Compose 文件、环境配置和镜像摘要。在原项目目录用旧文件执行 `docker compose stop xray-rs`，释放宿主机端口后再启动 `xun`。回滚时先执行 `docker compose stop xun`，再用原项目和旧配置启动旧服务。

`docker compose stop` 发送 SIGTERM，预留 20 秒排空连接。若配置增大了 `shutdownGracePeriod`，同步增大 `stop_grace_period`，使其超过排空时限。SIGHUP 只记录 WARN 并忽略，不重载配置；替换配置或切换镜像后执行 `docker compose up -d --force-recreate`。升级前保留旧配置与旧镜像标签或摘要，新配置可用 `config diff` 比较语义差异、`validate` 校验；回滚时恢复原配置和上一次的镜像摘要，再次校验并重建。`docker compose down` 移除容器和项目网络，不删除宿主机上的配置。
