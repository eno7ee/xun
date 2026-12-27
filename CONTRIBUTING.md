# 贡献指南

从 `main` 创建 `feat/`、`fix/`、`perf/`、`refactor/`、`build/`、`ci/` 或 `docs/` 短分支。每个 PR 聚焦一个行为，说明动机、验证结果和未覆盖的平台。门禁通过后 Squash Merge。

首次克隆后核对已有 Git Hooks，再执行 `scripts/setup-hooks.sh`。提交遵循 [AGENTS.md](AGENTS.md)：Conventional Commits 中文主题，正文包含 `行为变化：` 和 `验收：`。不要提交个人配置、令牌、真实链接或构建产物。

```sh
scripts/verify.sh --doctor
scripts/check.sh
scripts/verify.sh --profile=ci
scripts/verify.sh --profile=full
```

Linux CI 需要 Docker Compose。完整互通测试需另备与[兼容性矩阵](docs/06-compatibility.md)一致的官方 xray-core，放在 `xray-core-bin/xray` 或设置 `XRAY_CORE_BIN`。`scripts/verify.sh --list` 列出其他前置条件。

可选 TLA+ 校验使用 Java 和 [TLC 1.7.4](https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar)。核对 SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88` 后放入 `tla/tools/tla2tools.jar`。该工具不随源码分发。

发布流程见[发行说明](docs/release.md)。不提交私有配置或真实连接资料。
