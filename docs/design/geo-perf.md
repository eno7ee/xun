# geo 路由性能设计：超越 xray-core 的匹配结构与资产加载

> 行为对齐目标：xray-core v26.10.17（源码参考树 `xray-core-src/`）

## 1. 背景与目标

设计目标：**语义以与 xray-core 路由决策零分歧为下界，匹配结构与性能以超越 xray-core 为目标，选型不限于 core 的实现**。

性能阈值与复现命令由 geo 路由决策的验收用例承载（`perf_route_decisions_real_geo`），本文不复述数值。

设计动机：线性匹配结构的成本热点在 Suffix 匹配器每条目每探针 `format!` 堆分配 + 域名桶与 CIDR 全量线性扫描；真实资产规模（cn 段 11 万条目、geoip 全库 106 万 CIDR）下线性结构不可行。

## 2. xray-core 匹配基线

上游在 v26.10.17 将 geo 解析面迁至 `common/geodata/`（`common/strmatcher/`、`condition_geoip.go`、`geosite_compact.go` 在该版本已删除）；下表匹配器内部结构对应重构前的上游实现，`geoip:` / `geosite:` 运行时语法在 v26.10.17 不变。

| 维度 | core 实现 | 复杂度/特征 |
|------|-----------|-------------|
| 域名(Domain/Full) | `mph_matcher.go` MphMatcherGroup：对查询串**每个后缀位置**做 Rabin-Karp 滚动哈希，查两级最小完美哈希表 | O(字符数) 次哈希探测；`unsafe` 走 Go runtime memhash；`Match` 每次返回堆分配 `[]uint32`；Domain 条目以 `."+pattern"` 保证标签边界 |
| 域名(Plain/Substr) | `ac_automaton_matcher.go`：定长边数组 AC 自动机 | 每节点 `[validCharCount]Edge` 密集数组，内存换速度 |
| 域名(Regex) | 逐条 Go regexp | 无共享预筛 |
| IP | `condition_geoip.go`：`netipx.IPSet`（排序不相交区间 + 二分）+ max4≤24/max6≤64 启发式分桶 | **已是 O(log n)**；多 geoip 段逐段独立二分 |
| 资产加载 | `geosite_compact.go`：gob 全量预编译缓存 | 需离线预编译步骤，加载全量物化 |
| IP 字面量语义 | `session/context.go` GetTargetDomain 对非域名目标返回空串 → 域名条件不应用 | **IP 字面量目标不经过域名匹配** |

结论：rs 的 IP 匹配换二分只是追平 core 的类别；差异在三处：①域名 trie 按标签逐层查找，查询零分配；②IP 多段按决策合并单次二分 vs core 逐段独立二分；③加载按引用段惰性解码 vs core 全量物化（且免预编译步骤）。

## 3. 设计

### 3.1 常数项优化 + IP 短路

- Suffix 的 dotted 形式（`.{suffix}`）构建期预计算一次，查询期零分配：匹配器存 dotted 形式，`ends_with` 天然保证标签边界，精确名用等值臂。
- `to_lowercase` 与 `IpAddr` 解析每目标一次，循环不变量外提：Router 记录 `has_domain_rules`/`has_ip_rules`，route() 归一化一次传入 matches_rule。
- **IP 短路**：`route()` 对 IP 字面量目标直接跳过域名桶，与 core 语义对齐（`GetTargetDomain` 返回空串），同时省去对 ip 目标无效的域名匹配；v4/v6 字面量不匹配任何域名模式（含 keyword 文本命中与 full 同名），域名目标照常匹配。

### 3.2 域名反序标签 trie

- Domain/Full 条目按**标签反序**建 trie，节点带 suffix/full 双标记；查询沿 host 反序标签逐层下沉，兄弟节点较少时顺序查找，较多时二分查找。
- 标签边界语义与 `equal or subdomain` **精确等价**（逐标签比对，天然无 `.cn` 误配 `xcn.com` 类边界错误）；属性测试对拍暴力匹配器兜底（字母表含 xexample/example 边界碰撞）。
- `GeoSiteIndex` 按类型分桶。构建 trie 时，在每个父节点下按当前标签排序分组，兄弟节点连续存放。后缀规则已经覆盖的子域名无需再建节点。
- 内存：节点和标签字节分别连续存放，查询时直接比较标签字节，不分配堆内存。
- Keyword 语料 0 条保留线性（重启条件：Plain 条目成为主要成本）；Regex 372 条保留线性、命中规则序即返回。

### 3.3 IP 合并区间二分

- CompiledRule 的 ip 维度编译为单个 IpIndex（v4/v6 各一排序不相交区间表，重叠合并）；查询单次 `partition_point` 定位 + 区间包含判断，O(log n) 无回溯。规则内全部 IP 模式（CIDR、任意多个 `geoip:` 段、`geoip:private` 内置集）并入同一张表：规则内多段一次二分覆盖，而 core 逐段独立二分（netipx.IPSet），多段场景严格更少工作量。
- 合并范围止于规则内（any-match 语义下精确等价）；跨规则同决策合并不做：规则间维度是 AND（port/network 等），盲目并表会改语义，需维度守卫。重启条件：真实配置出现同决策多 geoip 规则且成为主要成本。
- 边界验收（单测）：/0 全族覆盖、嵌套 CIDR、相邻区间、单主机 /32//128、v6 文档前缀；属性对拍：随机重叠 CIDR 集 64 组 × 1 万地址 vs 线性 any-contains 零分歧。

### 3.4 资产加载与常驻内存

- `geosite.dat` 和 `geoip.dat` 各自按需查找，段名重复时取文件中的第一段。配置编译结束后，文件字节和段索引不再驻留。
- 查找在目标段结束处停止。查找范围内的截断、非法 varint 或段名 UTF-8 错误会导致配置失败，目标段之后的损坏不影响本次查找。域名类型、CIDR 地址长度和 `geoip` 的 `reverse_match` 只在引用相应段时检查。
- 对照 core：core 靠 gob 全量预编译（离线步骤 + 全量物化）；rs 无预编译、内存只含被引用段。

## 4. 验证策略

- **语义不变**：属性测试随机 host/CIDR 与暴力匹配器对拍 ≥1 万例零分歧（暴力版为金标）；`geo_real_assets` 真实资产按 kind 分层采样 rs↔core 对照零分歧。
- **性能度量**：`perf_route_decisions_real_geo` 结果仅打印不判定（report-only），50 µs 防退化阈值有断言，非性能验收门；同轮打印无规则基线与 build 峰值 RSS 增量。connect p50（全量规则）同轮对照自身无规则基线，开销目标 <20%。
- **分层归因**：常数项优化、trie、区间二分、资产加载逐项同轮度量，明确各项贡献。

## 5. 非目标

- 决策结果缓存/LRU：目标空间（域名）无界，内存风险大于收益。
- Aho-Corasick（Keyword 自动机）：真实语料 0 条；重启条件：真实语料 Plain 条目成为主要成本。
- Regex 字面量预筛 / Eytzinger 布局 / SIMD：仅当对应决策未达软目标时启用，不预先实现。
- 跨规则同决策 IP 区间合并：需维度守卫（规则间维度是 AND），重启条件见 §3.3。
