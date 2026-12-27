# XUN 正式版发布

在 `eno7ee/xun` 的 `main` 上准备发行。源码、发行文件和镜像使用同一个版本标签。准备、发布、处置失败的草稿分别授权。禁止移动标签、强制推送或覆盖发行文件。

## 发布准备

1. 运行 `scripts/setup-hooks.sh`、`scripts/verify.sh --doctor`。检查实际 Git 身份、SSH、GitHub CLI 账号、origin 的读写地址和工作区。准备匹配的 `xray-core-bin/xray`，核对 `scripts/verify.sh --list`。
2. 在短分支更新 `Cargo.toml`、工作区与 fuzz 的锁文件、`CHANGELOG.md`。版本采用 SemVer。运行 `scripts/check.sh` 后通过 PR 合并。发布准备提交使用 `chore: 发布版本 X.Y.Z`，以便 `ci.yml` 预构建候选包。
3. 回到干净的 `main`，快进到已合并的提交。设置 `tag=vX.Y.Z`，核对本地与远程均无同名标签。获准后运行 `scripts/release.sh prepare "$tag"`。此操作会尝试推送 main，随后执行完整门禁，含固定版本互通、330 秒长稳和发行构建。回执绑定提交及标签。回执有效且与远程一致时显示 `REUSED`。不要复制或手改回执。
4. 核实 `checks.yml` 与同提交的候选 CI。没有候选包时手动运行 `ci.yml` 验证各平台，标签流程会重新构建。只有同仓、同提交、首次运行成功、未满 24 小时且通过清单核验的候选包可被复用。

## 正式发布

获准后再次比对 `git rev-parse HEAD` 与 `git ls-remote origin refs/heads/main`。执行 `scripts/release.sh publish "$tag"` 推送附注标签。检查标签 CI 及调用的 `release.yml`。仅 `release` 环境的发布任务可写 Release，容器任务使用 `packages: write`。确认 GHCR 包为公开。

## 验收

在空目录中匿名下载四个平台的程序、四个同名 `.sha256` 文件和 `checksums.txt`。先核对 GitHub 发行摘要，再运行 `sha256sum -c checksums.txt`。用 Linux x86_64 执行 `scripts/release-preflight.sh "$tag" --assets-dir="$dir" --json` 核对文件集合、摘要、架构和版本。核对远端标签仍指向已验收提交。

用 `docker buildx imagetools inspect "ghcr.io/eno7ee/xun:$tag"` 验证 linux/amd64 和 linux/arm64。若本次为最新正式版，核对 `latest` 的索引摘要相同。匿名拉取和版本检查分别记录。

失败时保留标签和草稿，核对远端文件及任务日志后再决定恢复方式。已发布版本的问题使用新补丁版本修复。
