---
name: verify-formal-state-machines
description: 用 TLA+ 模型检查、真实代码 harness 与变异门验证 xray-proxy 两个处理器状态机——XUDP 上游注册表与 Vision 直拷过滤器。
disable-model-invocation: true
---

# 形式化验证:XUDP 注册表 / Vision 直拷过滤器

所有命令从仓库根执行,用工具的工作目录参数定位,不依赖 shell 当前位置。

本技能只提供**过程**。判定一律来自本次运行的退出码与报告,不缓存结果、测试计数或行号——那些会随代码漂移。模型与实现是两条独立证据线:模型检查不读 Rust 源,实现回归由 harness 抓;两者都动才算覆盖变更。

## 1. 覆盖对象

- **M1** `tla/m1/XudpRegistry.tla`:单个 Global ID 的注册表生命周期。性质见 cfg 中的不变式清单(`AtMostOneOwner`、`LiveHasUpstream`、`ActiveOwnsRoute`、`PlaceholderOwned`、`WindingDetached`)加 `TypeOK` 与无死锁。
- **M3** `tla/m3/VisionFilter.tla`:一个 ServerHello 记录按任意 TCP 读分片送入过滤器的判定行为(`SplitInvariant`、`DecidedStopsInspection`、`EnableNeedsDecision`、`EnabledOnlyForAead`)。

模型的界限与排除项写在各自 `.tla` / `.cfg` 头部,以文件为准。模型↔代码映射靠人工逐函数核对;实现改动后必须重新核对映射是否仍成立。

## 2. 前置

Java ≥ 11、Node ≥ 24、钉死的 `tla/tools/tla2tools.jar`。工具身份以现场实测为准:

```sh
sha256sum tla/tools/tla2tools.jar
java -version
node --version
cargo --version
cargo nextest --version
```

## 3. 模型检查

```sh
node tla/runner/verify.ts
```

runner 固定运行 m1/m3 的 good 与 Broken 四臂，使用仓库钉死的 `tla/tools/tla2tools.jar`，为每个臂在 `tla/out/` 下创建新的唯一阶段目录，不删除既有结果。它逐臂核对期望退出码、`done/report.md`、`done/tlc.out`、全部规则均有结论且无 `not checked`；stdout 输出一行机器可读 JSON。全部臂通过时退出 0，任一臂退出码不符或报告不完整退出 1，工具或 runner 失败退出 2。`chart.mmd` 只影响画图，不参与判定。

## 4. 真实代码 harness

```sh
cargo nextest run -p xray-proxy xudp_registry   # M1 的行为钉子
cargo nextest run -p xray-proxy vision          # M3 的行为钉子
```

测试名以当前代码为准(`cargo nextest list -p xray-proxy` 查),不从本技能复制。

## 5. 变异敏感性门(每次覆盖变更后重跑)

- **旋钮**:§3 的 `*Broken.cfg` 只换常量,证明模型对缺陷形状敏感,不证明实现敏感。
- **实现变异**:在 `/tmp` 隔离副本上注入一处代表性缺陷,跑 §4 子集,期望指定钉子失败;若全绿说明没有真正编译运行变异体(假阴性),门失败。副本需根 `Cargo.toml`、`Cargo.lock`、`.cargo/`、`crates/`,结束时删除。

变异脚本与期望失败测试名在改动后须按当前代码重新推导;不要复用旧命令里的行号、常量文本或测试名。变异前先 grep 确认目标模式存在,变异后确认替换发生。

## 6. 失败处理

1. **good 检查破坏(exit=1)**:先把反例整条轨迹映射到代码函数序列,验证在锁语义下联合可达。不可达则是模型编码错,修模型;可达则是产品缺陷,记录轨迹、函数与危害,修复属产品工作——绝不为此改弱性质或界限换绿。
2. **knob 全绿**:模型旋钮失去敏感性,修模型后重跑。
3. **变异门全绿**:确认副本真的重新编译、钉子名与当前代码一致;仍检不出则门失败。
4. **exit=2 / 报告不完整**:读 `tlc.out` 尾部定位(SANY 语法错、jar 校验和不符、Node 版本),修复环境后重跑;这类结果不计入通过声明。
5. **状态数漂移**:确定性设置(`-workers 1 -fp 0`)下状态数可复现。runner 只报告本次状态数，不隐式与上次运行比较；只有显式给定对照基线时才比较，漂移先查模型/runner/jar 是否被改,再查工具版本。

## 7. 变更协议

下列输入变化时,声明结果前必须重跑对应门:

| 变更 | 必跑 |
|---|---|
| `xudp_registry.rs` / `mux_udp.rs` 挂载路径 | §3 m1-good、§4 子集 1、§5 实现变异;人工核对模型↔代码映射 |
| `vision/filter.rs`、`sniff.rs` 相关常量 | §3 m3-good、§4 子集 2、§5 实现变异;同上 |
| `tla/**`(模型、cfg、runner、jar) | §3 全部四条 + 确认旋钮仍检出;jar 变化需重录 sha256 |
| Rust 依赖 / `Cargo.lock` | §4 两子集 + §5 |

模型更新永远是人工编辑:实现改动不会自动传播到模型。只改模型并跑绿,证明的是模型敏感性,不是实现回归被检出。

## 8. 证据与清理

- `tla/out/<阶段>.<随机>/done/` 仅供本地留档(`tla/out/` 已忽略);runner 创建新目录而不删除既有结果。残留 `draft/` 表示运行中断,该目录不计入通过,重跑由 runner 创建新目录。
- `/tmp` 变异副本与探针目录在成功与失败路径上都删除。清理只动任务自有产物,不对工作区做 `checkout`/`reset`/`clean`。
- 结果写提交信息,不在本技能或任何文档里缓存基线数字。不记录密钥或与验证无关的私有内容。
