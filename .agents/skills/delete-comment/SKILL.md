---
name: delete-comment
description: 审查 xray-rs Rust 源码注释，删除一切不可机械验证的断言，让理由由测试承载、债务由可执行清单承载。
disable-model-invocation: true
---

# 删除源码注释

默认范围 `crates/**/*.rs`；排除 vendored 参考实现、生成文件与工作区之外的代码。先检查 `git status`，保留已有用户改动。

## 判据

注释是前一位作者对自己推理的权威性断言，会让 agent 停止追问。唯一的问题是：**这条注释的真实性是否与代码形成了机械绑定？** 没有绑定就是债务。

按以下顺序判定，命中即处置：

- **Excuse**：为固定延迟、静默忽略、绕过验证或其他脆弱实现开脱。删除注释，然后**二选一**：修掉代码，或把该行为转成 `#[ignore]` 测试并命名为 `workaround_<problem>`（断言当前被容忍的坏行为）。只删注释而保留 workaround 不算完成——那只是把债务从"被合理化"变成"沉默"。
- **Legitimacy / Intent claim**：`intentionally`、`by design`、`acceptable`、`we assume`、`upstream does this so`、`known limitation`、`for now`、`do not fix` 之类给代码盖章的措辞。删除。要表达的事实写成客观陈述；无法写成客观陈述的说明它不是代码事实。
- **Unverifiable assertion**：理由、动机、被否决的备选、测量结论。删除。理由的可证伪形式是测试名或断言；不可证伪的动机进 git 提交信息，不进阅读路径。
- **Tautology**：只复述邻近标识符、控制流、测试名或断言。删除。
- **Stale / Historical**：描述已移除的实现或历史步骤。删除，不把历史叙述改写成当前实现说明。
- **Decorative**：分隔线、章节横线、空注释、残句。删除。

## 必须保留（机械绑定）

- `///`、`//!`、`/**`、`/*!` rustdoc：编译器与 `-D warnings` 保证其挂在现存 item 上。只写可观察契约，不写动机。
- `// SAFETY:` 及连续说明行：`undocumented_unsafe_blocks` lint 强制。必须真的证明不变量，不能当免责声明。
- 编译器、格式化器、测试工具要求的指令注释。
- 字节偏移、wire 布局、单位标注：**仅当**有 golden 测试断言同一数值时保留；没有对应测试就补测试或删注释。

只有 rustdoc 与 `// SAFETY:` 及其连续说明行由扫描器自动排除。工具指令与有测试保护的字节标注仍是普通注释，计入预算并参与 `--smells` 扫描；新增豁免必须改代码或补测试，不能靠放宽 `scripts/comment-budget.json`。

## 执行

1. 用 Rust 感知的扫描枚举注释；纯文本搜索 `//` 只作候选，字符串、raw string、嵌套块注释会误报。
2. 先跑 `python3 scripts/check-comment-ratchet.py --smells`，逐条处理其候选项。
3. 逐块判定并执行对应动作；Excuse 类必须落到代码修复或 `workaround_*` 测试，不允许"仅删注释 + 建 issue"。
4. 删除注释后跑 `python3 scripts/check-comment-ratchet.py --ratchet` 递减预算。禁止手工放宽预算来让检查通过。
5. 跑 `scripts/check.sh`（fast lane 入口）验收；迭代时可用 `python3 scripts/check-comment-ratchet.py --smells` 定位候选。
6. 报告审查范围、分类数量、删除行数、转成 `workaround_*` 测试的债务、无可判定项与验证结果。

估算删除量时分别统计纯注释行与行尾注释；删除行尾注释通常不减少源文件行数。rustdoc、`SAFETY`、工具指令与有测试保护的字节标签单列为保留项。
