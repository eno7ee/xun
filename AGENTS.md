# AGENTS.md

XUN · 巽：用 Rust 实现 Xray 的 REALITY 代理协议,目标是与 xray-core 互通。Cargo workspace。

## 硬约束

- **自研 TLS 栈**:`crates/xray-tls` 手写 TLS 1.3 握手消息的解析与构造——REALITY 需要对握手内容做字节级控制。TLS 相关改动一律在 xray-tls 内实现,不引入 rustls/ring/aws-lc-rs。
- **协议兼容**:改动协议行为前,先对照字节级唯一事实源 `docs/01a-protocol-details.md`(握手、SessionId、认证数据、ML-KEM、Spider),回落见 `docs/01-reality-protocol.md` §3.3。Go 参考源码不随仓库分发；仅在自行准备后用 `test -d reality-src` 或 `test -d xray-core-src` 确认目录存在，再查阅对应源码。缺失时以上述文档为准。

## 约定

- **依赖**:新增依赖声明在根 `Cargo.toml` 的 `[workspace.dependencies]`,crate 内以 `dep.workspace = true` 引用。后量子原语用 RustCrypto `ml-kem`/`ml-dsa`(纯 Rust)。
- **密钥卫生**:密钥材料实现 `Zeroize`(沿用现有模式 `#[zeroize(drop)]`),比较走 constant-time(`subtle`)。
- **验证入口**:单一入口 `scripts/verify.sh`。每次改动后跑 `--profile=fast`;Linux 扩展门禁跑 `--profile=ci`(含 fast,需 Docker Compose);涉及协议互通跑 `--profile=full`(需 pinned `xray-core-bin/xray`);打 tag 前跑 `--profile=release --tag=v<版本>`。`--list` 仅打印各层命令与资产清单,不检查本机状态;`--json` 输出逐层状态,`--crate=<名>` 收窄 fast 迭代。`scripts/check.sh` 保留为 fast 别名。统一用 `cargo nextest run`,nextest 不运行 doctest,需要时单独 `cargo test --doc`。fast lane 含注释 ratchet、`--smells`、修订记录与依赖策略检查;release 档含 release 构建与 `--version` 对账。首次 clone 后运行 `scripts/setup-hooks.sh` 安装版本化 git hook,pre-push 跑门禁,commit-msg 校验提交信息。
- **语言**:代码、标识符、rustdoc 用英文(各 lib 已开 `#![warn(missing_docs)]`);面向人的文档(`docs/`)用中文。
- **术语**:领域术语的唯一事实源是根 `GLOSSARY.md`(如 AuthKey、ShortId、回落、Spider);写文档沿用既有术语,引入新领域概念时登记进去。
- **注释**:真实性必须与代码形成机械绑定。只保留 rustdoc、`SAFETY`、工具指令、有 golden 测试保护的字节标签;其余一律删。扫描器自动豁免的只有 rustdoc 与 `SAFETY` 及连续说明行,工具指令与字节标签仍计入普通注释预算;新文件预算为 0。注释与 rustdoc 不记录日期或修订记录,时间点由 git 承载。理由写成测试名或提交信息,不为 workaround 写开脱注释——被容忍的坏行为用 `#[ignore]` 测试命名为 `workaround_<problem>`。`--smells` 候选必须为 0。
- **事实源**:协议字节事实 `docs/01a-protocol-details.md`;与 xray-core 的有意差异及刻意不实现的项 `docs/06-compatibility.md`;验收口径与复现命令在测试与 `verify.sh`;术语 `GLOSSARY.md`;API 文档由 rustdoc 生成。同一描述性事实不写进第二份文件;决策与动机由 git 历史承载。

## 技能

- `.agents/skills/delete-comment/`:注释审查与清理,人触发。
- `.agents/skills/verify-formal-state-machines/`:XUDP 注册表与 Vision 过滤器状态机的 TLC 验证,人触发,需 `tla/` 模型。

## Git 提交

- 在 `main` 上创建短分支，经 PR 和 Squash Merge 合并。写入前核对仓库、分支和 Git 身份。提交、推送、运行远程 CI、发布、删除均须有对应授权。
- 使用独立超时和可追踪的进程组运行后台验证，退出时回收本次进程。不得使用无限循环制造压力。

- 信息采用 Conventional Commits 类型前缀:feat、fix、docs、refactor、test、perf、build、ci、chore。
- 主题行用一句中文概括改动,不加句号,不展开细节。
- 正文概括动机与要点,要点用列表;概括性说明优先,细节由 diff 承载,不在正文罗列。
- 用普通句子与列表表达,避免括号补充、破折号连接、斜杠并列和引号嵌套。
- 行为变化与验收各写一句,验收写明命令与测试计数。
- 提交前跑 `scripts/check.sh`。

## 发版

准备版本、正式发布、验收或恢复失败任务前，先读 `docs/release.md`，按授权阶段执行 `scripts/release.sh`。准备不等于授权发布；已通过的同提交同标签发布门禁使用原回执，不重复执行。不得绕过钩子、移动已有标签或删除发行版重建。

## 文档

根目录 `CHANGELOG.md` 按产品版本记录用户可见变化。文档自身的修订记录只保留在 Git 中。

只写外部事实(协议线序、行为差异、刻意不实现的项)与入口导航。实现状态、测试计数、日期、修订记录、里程碑、决策记录不进文档,由测试、git 与验证命令承载。设计动机写提交信息,不另立文档。
文档互不引用:docs/ 内任何句子去掉引用后须自足为真;跨文档指针只允许出现在 `docs/00-overview.md` 的文档索引一节,正文只引用机械对象(测试名、符号、命令、路径)。检查入口 `scripts/check-hygiene.py`(fast lane 强制,单次扫描覆盖注释预算、注释气味、Rust/哈希注释与文档的修订记录及文档引用)。
