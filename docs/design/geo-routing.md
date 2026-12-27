# geoip/geosite 路由设计

> 行为对齐目标：xray-core v26.10.17（源码参考树 `xray-core-src/`）

## 1. 背景

加载 v2ray `.dat` 资产，支持 `geoip:<cc>` 与 `geosite:<tag>` 路由规则；`geoip:private` 为内置。

## 2. xray-core 语义基线（v26.10.17）

- **格式**（`app/router/config.proto`）：
  - `GeoSiteList{entry: GeoSite[]}`，`GeoSite{country_code: string, domain: Domain[]}`；
  - `Domain{type: enum{Plain=0, Regex=1, Domain=2, Full=3}, value: string, attribute[]}`——`attribute` 为 `@attr` 过滤用，rs 首版不解析（未知字段按 wire 规则跳过）；
  - `GeoIPList{entry: GeoIP[]}`，`GeoIP{country_code: string, cidr: CIDR[]}`，`CIDR{ip: bytes(4|16), prefix: uint32}`，`GeoIP.reverse_match` 首版不支持。
- **匹配语义**（v2ray condition）：`Plain` 为子串包含；`Regex` 为正则；`Domain` 为根域（值相等或以 `.值` 结尾）；`Full` 为精确相等。geoip 即 CIDR 前缀匹配。
- **规则语法**（`infra/conf/router.go`）：`geosite:<tag>`（可带 `@attr`，rs 不支持，遇 `@` 配置期报错）、`geoip:<cc>`；`geoip:!` 否定语法 rs 首版不支持（配置期报错，拒绝静默错配）；`geoip:private` 保持内置。
- **资产定位**：xray-core 按 `XRAY_LOCATION_ASSET` 环境目录、可执行目录等顺序定位（`common/platform/others.go GetAssetLocation`），文件名 `geoip.dat` / `geosite.dat`。

## 3. rs 设计与决策

- **解码自研**：只用到 protobuf wire format 子集（varint、length-delimited、repeated），`xray-proxy` 内新增 `geodata` 模块手写解码，不引 protobuf 依赖（沿用"能自研的不引库"先例）。
- **正则**：引入 `regex` crate（纯 Rust、无传递依赖），用于 `Regex` 型 geosite 条目。规则集在配置期编译，数据路径零正则开销。
- **资产定位**：XUN 优先使用 `routing.geoAssetDir`（目录，取 `<dir>/geoip.dat`、`<dir>/geosite.dat`）；缺省时依次读取 `XUN_LOCATION_ASSET`、`XRAY_LOCATION_ASSET`；三者皆无而规则引用 geo 前缀、或目录/文件/section 缺失时配置期报错（保留"响亮失败"原则），无工作目录回退。
- **性能**：`.dat` 按被引用段惰性解码并缓存；域名 Domain/Full 入反序标签 trie（O(标签数) 查询，Keyword/Regex 线性保留），IP 按规则维度编译为排序不相交区间表（二分查找）。性能阈值与测量口径由 geo 路由决策的验收用例承载。
- **测试**：最小 `.dat` fixture 由测试内手写 protobuf 编码器运行时生成到临时目录（不进仓；router 单测复用 `geodata` 测试编码器，e2e 跨 crate 自带同款最小编码器）；rs 路由 e2e 与 xray-core 对照 e2e 同用该 fixture（xray-core 经 `XRAY_LOCATION_ASSET` 指向 fixture 目录）。入口：最小 fixture 的 rs↔xray-core 对照 e2e 当前 NOT-RUN；`crates/xray-bin/tests/geo_real_assets.rs`（真实资产深度对照，`#[ignore]` 按需运行）。

## 4. 边界

- 不支持 `@attr` 过滤、`geoip:!` 否定、`reverse_match`（均配置期显式报错）。
- 不做 geo 数据的下载/更新；资产由部署方提供。
- 规则加载数量级：真实数据下 cn 段 11 万条目、CATEGORY-ADS-ALL 19.5 万条目、geoip 全库 106 万 CIDR；解码为配置期一次开销。
