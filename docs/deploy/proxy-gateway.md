# 常规代理网关部署路径

部署一个「本地应用先接 socks/http 入站，再按路由分流（代理/直连）」的最小网关。最小配置不含 DNS 模块与嗅探：socks/http 入站的请求自带域名（SOCKS5 CONNECT / HTTP 绝对 URI），域名路由直接可用；透明流量或需要 DNS 解析时再按 §8 扩展。

## 1. 前提

- 一个可用上游（示例以 REALITY 服务端为代理出站；纯直连网关删掉 proxy 出站即可）。
- 二进制与布局按服务端部署的同一惯例：专用系统用户运行，`/usr/bin/xun` + `/etc/xun/config.json`（`0640 root:xun`），日志走 stdout → journald。
- 模板：`configs/gateway/proxy-minimal.json`（socks 10808 + http 10810，附带测试凭据，**替换为你的 genconfig 产物**）。

## 2. 最小配置逐项

以下为示意配置。`vless` 出站的凭据字段此处省略，不可直接粘贴；完整字段以 §1 的 `configs/gateway/proxy-minimal.json` 为准。

```json
{
  "log": {"loglevel": "warning"},
  "inbounds": [
    {"listen": "127.0.0.1", "port": 10808, "protocol": "socks",
     "settings": {"udp": true}, "tag": "socks-in"},
    {"listen": "127.0.0.1", "port": 10810, "protocol": "http",
     "settings": {}, "tag": "http-in"}
  ],
  "outbounds": [
    {"protocol": "freedom",  "settings": {}, "tag": "direct"},
    {"protocol": "vless",    "settings": { "...vnext + realitySettings..." }, "tag": "proxy"},
    {"protocol": "blackhole","settings": {}, "tag": "block"}
  ],
  "routing": {"rules": [
    {"type": "field", "outboundTag": "proxy", "domain": ["www.iana.org"]}
  ]}
}
```

要点（部署时最容易踩的三处）：

- **默认出站为 `outbounds[0]`**。模板把 `direct` 放第一位：路由不命中的流量直连。把 proxy 放第一位则是全量代理（客户端配置模板 `configs/client/socks-reality.json` 就是这个形态）。
- 域名规则形态：`"full:host"` 精确、`"domain:suffix"` 含子域、裸串按后缀、`"regexp:…"` 正则、`"geosite:…"` 数据集；IP 规则用 `"ip": ["CIDR"]` 或 `"geoip:…"`。
- 出站凭据来自服务端 `genconfig --with-client` 的 `server-client.json`：`vnext[].users[].id` = UUID、`realitySettings.publicKey/serverName/shortId/spiderX/fingerprint` 与服务端汇总一一对应。

校验与启动：

```console
$ xun -c gateway.json validate && echo OK
$ xun -c gateway.json run &
```

## 3. 本地应用接入

两种方式（入站已各自监听回环）：

```console
# socks5（UDP 伴随已开）
$ export ALL_PROXY=socks5://127.0.0.1:10808        # 部分工具认 all_proxy
$ curl --socks5-hostname 127.0.0.1:10808 https://www.iana.org/

# http 代理
$ export http_proxy=http://127.0.0.1:10810 https_proxy=http://127.0.0.1:10810
$ curl https://www.iana.org/
```

应用内配置同理（浏览器/程序填 socks5 或 http 代理地址）。**对内网监听**：把 `listen` 改为 `0.0.0.0` 或内网 IP，同时配置防火墙限制来源。入站无内置认证，不要暴露公网（http 入站可配 `settings.accounts` 基本认证）。

## 4. 两条路径分别验证（核心验收）

模板规则：`www.iana.org` → proxy，其余 → 默认 direct。两条路径的可观测差异在上游服务端有没有出现 vless 入站连接：

```console
# 代理路径（规则命中 → REALITY 链）
$ curl --socks5-hostname 127.0.0.1:10808 -o /dev/null -w "HTTP %{http_code}, %{size_download} bytes\n" https://www.iana.org/
HTTP 200, 6253 bytes

# http 入站走同一条链
$ curl -x http://127.0.0.1:10810 -o /dev/null -w "HTTP %{http_code}, %{size_download} bytes\n" https://www.iana.org/
HTTP 200, 6253 bytes

# 直连路径（规则未命中 → 默认 freedom；服务端日志无新 vless 连接）
$ curl --socks5-hostname 127.0.0.1:10808 -o /dev/null -w "HTTP %{http_code}, %{size_download} bytes\n" https://example.com/
HTTP 200, 577 bytes

# 服务端侧核对：代理路径请求后应出现 vless-reality-in 连接记录
$ grep -c "vless-reality-in" server.log
```

## 5. 选路复核与机器可读（explain）

决策与运行共用同一套路由代码，`explain` 是「为什么走这条出站」的本地重放（无需运行中的服务）：

```console
$ xun -c gateway.json explain --to www.iana.org:443 --inbound socks-in
Route explanation
  inbound: socks-in
  target:  www.iana.org:443 (tcp)

Premises
  domainStrategy: AsIs
  dns: no-resolve
  sniffing: disabled

Rules
  #0   domain=[www.iana.org] -> proxy                     MATCH

Decision
  outbound: proxy (reality)
  certainty: definitive

Notes
  - no rule required a DNS lookup
```

```console
$ xun -c gateway.json explain --to example.com:443 --json
{
  "input": { "inbound": "socks-in", "to": "example.com:443", "network": "tcp", ... },
  "premises": { "domain_strategy": "AsIs", "dns": { ... } },
  ...
}
```

判读规则：

- `certainty: definitive` 表示前提完备，决策可信复现；`assumption` 表示有前提是假设（嗅探未确认 / DNS 未解析），列出在 `assumptions` 里。
- 决策与实际不符时：先核对 `--inbound`（默认取第一个入站）、`--network`、`--source` 是否与真实流量一致；透明流量还需 `--protocol/--sniff-domain` 显式假设（嗅探不可本地重放）。

## 6. 失败可解释

运行期失败日志带 `stage` / `error_class` 结构化字段，速查表：

| error_class | 常见含义 | 部署者动作 |
|---|---|---|
| refused / timeout | 上游拒绝/超时（dial 阶段） | 上游服务端地址端口、网络可达性 |
| tls-auth | REALITY/VLESS 认证失败 | 出站凭据与服务端不一致（publicKey/shortId/SNI/UUID） |
| dns-fail | DNS 解析失败 | 需要域名解析的规则/出站检查 DNS 模块或系统解析 |
| no-route | 路由无出站可匹配 | 检查 `routing.rules` 与默认出站（`outbounds[0]`） |
| limit | 连接数/预认证超限 | 检查 `maxConnections` 与慢客户端 |
| internal | XUN 内部错误 | 保留完整日志上报 |

定位顺序：先 `explain` 复核选路是否符合理想，再看日志字段定位执行段。选路错是配置问题（改规则）；选路对但执行错是网络/上游问题（按 error_class 处理）。

## 7. 偶发首连抖动

进程冷启动后约 1.5s 内，经 http 入站 CONNECT 走 REALITY 链的首次请求可能出现一次 `curl (35) TLS unexpected eof`，属偶发，非确定性缺陷。遇到该错误先重试；持续复现时抓双端日志上报（gateway 侧 handshake/relay 段 + 上游服务端 vless-in 段）。

## 8. 扩展方向（超出最小配置时）

- 透明入站（TPROXY/REDIRECT 劫持局域网流量）：属透明网关部署路径，不在本文。
- 按域名解析结果路由（`domainStrategy`）与 DNS 劫持（`protocol: "dns"` 出站）、FakeDNS、DoH 上游已支持，按配置启用。
- 出站负载均衡/故障切换（balancer，`random`/`roundRobin` 策略与 `fallbackTag`）已支持，按配置启用。
- 运行期统计与状态：配置 `"api": {"listen": "127.0.0.1:10909"}`（可选 `api.token`），提供 HTTP/1.1 JSON 端点、`GET /status` 与 gRPC StatsService 兼容面；本机可用 `xun -c gateway.json status [--json]` 查询，`doctor` 检查环境、权限与配置无效项。
