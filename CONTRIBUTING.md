# 贡献指南

开发前确认工作区干净，执行 `git-id status` 核对身份。切换到 `main` 后执行 `git pull --ff-only origin main`，再用 `git switch -c <类型>/<主题>` 创建短分支。类型选用 `feat`、`fix`、`test`、`perf`、`refactor`、`build`、`ci`、`docs` 或 `chore`，主题用英文小写单词，以连字符分隔，例如 `test/reality-routes`。

每个 PR 聚焦一个行为，说明动机、验证结果和未覆盖的平台。合并前同步最新 `main`，等待 Linux 和 Windows 必需检查通过后 Squash Merge。合并后切回 `main`，再次执行 `git pull --ff-only origin main`。下一项工作另建分支，不复用已合并的分支。

首次克隆后核对已有 Git Hooks，再执行 `scripts/setup-hooks.sh`。提交遵循 [AGENTS.md](AGENTS.md)：Conventional Commits 中文主题，正文包含 `行为变化：` 和 `验收：`。不要提交个人配置、令牌、真实链接或构建产物。

```sh
scripts/verify.sh --doctor
scripts/check.sh
scripts/verify.sh --profile=ci
scripts/verify.sh --profile=full
```

用 `scripts/verify.sh --doctor --profile=ci` 或 `--profile=full` 预检本地工具和资产。Linux CI 需要 Docker Compose。完整互通测试需另备与[兼容性矩阵](docs/06-compatibility.md)一致的官方 xray-core，放在 `xray-core-bin/xray` 或设置 `XRAY_CORE_BIN`，同目录的 `VERSION.txt` 首行须包含对应的 `v` 前缀版本号。`scripts/verify.sh --list` 列出其他前置条件。

局部迭代可用 `scripts/verify.sh --profile=fast --crate=xray-vless --json`。自动化读取 `scope` 和 `crate` 确认验证范围，`duration_ms` 是本次执行耗时。`tests` 仅统计 `tests_profile` 指定层的 nextest 摘要；复用验证结果、未运行测试或无法取得完整摘要时为 `null`。门禁结果以 `status` 和退出码为准。

可选 TLA+ 校验使用 Java 和 [TLC 1.7.4](https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar)。核对 SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88` 后放入 `tla/tools/tla2tools.jar`。该工具不随源码分发。

发布流程见[发行说明](docs/release.md)。不提交私有配置或真实连接资料。
