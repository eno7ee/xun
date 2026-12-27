# uTLS 指纹模拟设计

> 指纹对齐目标：pinned uTLS 的 `Hello*_Auto` 预设，对应 Chrome 133 / Firefox 148 / Safari 26.3；指纹模块位于 `crates/xray-tls/src/fingerprint/`（版本 chrome_133 / firefox_148 / safari_26_3，旧版本构造器保留）。
> 金标：`crates/xray-tls/tests/fingerprint_golden.rs`，三预设字节级比对。
> 行为对齐目标：xray-core v26.10.17（源码参考树 `xray-core-src/`）。
> 范围：随机化指纹与 Roller 暂缓（重启条件：出现 hello 级定向封锁的真实情报）；Fake Session Tickets 不需要——xray-core REALITY 客户端显式 `SessionTicketsDisabled: true`（`xray-core-src/transport/internet/reality/reality.go:151`），REALITY 连接不走会话恢复。
> 唯一保真偏差：Firefox 148 parrot 的 P-256（share 与 `supported_groups` 声明双侧同剔，见 `Fingerprint::key_shares`）；builder 保证 `supported_groups` 不声明发不出 share 的群组——Go 1.26+ 目标服务器偏好 MLKEM768，声明未分享会触发 HelloRetryRequest，rs 状态机不跟 HRR。

## 1. 概述

XUN 的 TLS 指纹能力来自自研 `crates/xray-tls` 的 `fingerprint/` 模块，静态预设对齐 pinned uTLS 的 `Hello*_Auto` 目标；随机化指纹与 Roller 属暂缓范围（见头部范围注记）。

### 1.1 现行预设与钉子

| 预设 | 构造器 | 金标测试 |
|------|--------|------|
| Chrome 133 | `ChromeFingerprint::chrome_133()`（旧版本 `chrome_120()` 保留） | `golden_chrome_133_matches_utls` |
| Firefox 148 | `FirefoxFingerprint::firefox_148()` | `golden_firefox_148_matches_utls` |
| Safari 26.3 | `SafariFingerprint::safari_26_3()` | `golden_safari_26_3_matches_utls` |

预设的算法细节、扩展顺序与 GREASE 处理由 rustdoc 承载（`cargo doc --open`）：`fingerprint/mod.rs`（`Fingerprint` 结构、`extension_order`、builder 替换 GREASE、`key_shares` 的 P-256 偏差注记）与 `fingerprint/{chrome,firefox,safari}.rs`。设计注记（字面量即数据、不做逻辑分支）见 `fingerprint/mod.rs` 模块文档。

### 1.2 范围与保鲜策略

- 随机化指纹 / Roller / Fake Session Tickets：不做。暂缓项的重启条件与 Fake Session Tickets 的不需要判据见文件头部范围注记。
- 版本保鲜策略：预设 pin 在 uTLS `Hello*_Auto` 目标上升级版本，`crates/xray-tls/tests/fingerprint_golden.rs` 字节级金标随之更新锁定（重生成命令见该测试头注）。
