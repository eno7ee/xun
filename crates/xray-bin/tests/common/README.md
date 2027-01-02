# tests/common — shared e2e scaffolding

Each file under `tests/` is its own test binary; `tests/common/` holds the
scaffolding they used to copy-paste. `tests/common/mod.rs` declares every
module once, so a test binary only needs:

```rust
mod common;

use common::guard::ProcessGuard;
use common::net::wait_listening;
```

Every module under `common/` carries a file-level `#![allow(dead_code)]`:
a helper included by many binaries is flagged per binary unless each of
them uses every item, so the warning no longer means "unused anywhere" —
grep the tests before deleting a helper. Module dependencies: `spawn` needs
`guard`, `spawn_logged` needs `guard` and `tmpdir`, `config` needs `tmpfile`,
`tmpfile` needs `tmpdir`, `xray_core_bin_str` needs `xray_core_bin`, `socks`
needs `net`, `cert` needs `xray_core_bin`, `spawn_logged`, `tmpfile`,
`tmpdir`, `net`, and `guard`, `spawn_xray` needs `xray_rs_bin`,
`xray_core_bin`, `spawn`, and `guard` — include the dependencies when you
include the dependent.

## Modules

| module | provides |
|---|---|
| `guard` | `ProcessGuard` (kill + reap on drop) |
| `spawn` | `drained(Command)` — pipes drained in background threads |
| `spawn_logged` | `logged(Command, log)`, `spawn_tagged(scope, tag, bin, args)`, `spawn_pid_named(scope, bin, args)` — output appended to a log file |
| `net` | `wait_listening(addr, what)` — 15 s readiness poll; echo servers (`spawn_tcp_echo_thread`, `tcp_echo_on`, `spawn_tcp_echo`, `udp_echo`); `loopback_addr`; `round_trip` / `direct_round_trip` / `echo_roundtrip` |
| `socks` | no-auth SOCKS5 CONNECT (`connect`, `connect_async`, `connect_dest`), `SocksDest` (all ATYP forms), routing asserts, UDP ASSOCIATE + datagram framing, `round_trip_burst`, `stream_volume` |
| `cert` | `xray tls cert` pipeline (`xray_core_tls_cert`, `mint_tls_cert`, `relabel_key_armor`), camouflage-target config, standalone `spawn_xray_core_tls_target` |
| `spawn_xray` | `spawn_xray_rs(config)` / `spawn_xray_core(config)` — drained |
| `pattern` | `pattern_byte` + the byte-integrity drivers (`drive_pattern`, `drive_duplex_pattern`; volume is a call-site parameter) |
| `vless` | VLESS wire-format probes: `request_header`, `connect`, typed-API `request_bytes` |
| `reality` | in-process REALITY client for the perf tests: `client_config`, `open_connection` (connect + prime sequence), `RESPONSE_PRIME` |
| `config` | `temp_config(scope, name, content)` — temp `<name>.json` |
| `dns` | canned DNS wire queries and answers (`query`, `build_message`, `parse_query`, `answer_a`, `answer_aaaa`) |
| `inbound` | VLESS+REALITY inbound object builder (`reality_inbound`) |
| `tls` | minimal TLS ClientHello fixture (`client_hello`) |
| `tmpdir` | `temp_scope_dir(scope)` — per-binary temp directory |
| `proc` | `/proc` + `ss` sampling for resource gates: `Snapshot` (`rss_kib`, `peak_kib`, `threads`, `fds`), `snapshot(pid)`, `status_field`, `fd_growth`, `udp_socket_memory(pid)` (per-socket `rb`/`tb`/`r`/`t`; `None` when `ss` is missing) |
| `tmpfile` | `temp_file_path(scope, name, content)` — temp file, returns path |
| `xray_rs_bin` | path of the built `xun` |
| `xray_core_bin` | path of the reference `xray-core` (`XRAY_CORE_BIN` override) |
| `xray_core_bin_str` | the above as an owned `String` |

Single-consumer helpers stay in the test binary that uses them;
`geo_real_assets` keeps its 90 s readiness poll and `perf_baseline` keeps
its drained-style `spawn_process` as local exceptions.

## Port allocation

e2e files bind fixed loopback ports (the config is written before the
child starts), and cargo runs test binaries in parallel while `nextest`
also parallelises tests inside one binary. A duplicated port therefore
surfaces as an immediate `AddrInUse` failure in an unrelated test. Every
file owns a block, and `#[ignore]` manual tests get their own block rather
than sharing a default test's ports: a manual `--ignored` run does execute
them next to the defaults.

The table below is the registry, not the source of truth: the constants in
the test files are. A row that drifts from the code hides the collision
instead of preventing it, so verify a new block against the code, not
against this table alone:

```sh
for f in crates/xray-bin/tests/*.rs; do
  grep -oE '\b(19[0-9]{3}|10[0-9]{3})\b' "$f" \
    | sort -u | sed "s|^|$f |"
done | awk '{print $2" "$1}' | sort -n \
  | awk '{c[$1]=c[$1]" "$2} END {for (p in c) if (split(c[p],a," ")>1) print "DUP", p, c[p]}'
```

The scan covers every port-shaped literal, not just `const .. u16`
declarations: echo addresses written inline as `SocketAddr::new(.., p)`
carry the same collision weight.

Any `DUP` line is a real collision; `AddrInUse` will surface it in an
unrelated test.

Known collision: `mux_interop`'s ignored baseline arms use echo/TLS
ports 19212/19213, which `shutdown_signals` also uses in default tests. A
manual `--ignored` run of `mux_interop` in parallel with the default suite
can collide; reassign one block before treating the registry as collision-free.

```text
file                                    ports
shutdown_signals                        echo 19198/19212/19213 (one disjoint
                                        set per test), SOCKS 10830,
                                        10833-10836, API 10904-10908
status                                  SOCKS 10880-10887, 10889, API
                                        10920-10929, echo 19330-19332
dns_hijack_e2e                          19315-19319 (19319 is the xray-core
                                        parity listener; fake upstreams bind
                                        ephemeral ports)
dns_perf (manual)                       19340 (SOCKS), 19341 (fake DNS
                                        upstream)
geo_real_assets                         19210-19211, 10831-10832
memory_profile (manual)                 19196
mux_interop                             19182-19183, 19218, 19446-19447,
                                        19811-19812
mux_interop (manual perf/loopback)      19212-19213, 19215-19217, 19454,
                                        19457-19458, 19472, 19474,
                                        19813-19814, 19816, 10875;
                                        19212-19213 also used by
                                        shutdown_signals - see note below
perf_baseline (manual)                  19219-19220, 19450
stress_soak (manual)                    echo 19320-19323 (19320 TCP,
                                        19321-19323 UDP), 10858-10859;
                                        fault_load echo 19324-19325
                                        (19324 TCP, 19325 killable TCP),
                                        10860-10862; release_reuse and
                                        bulk_4k cycles bind an ephemeral
                                        killable echo, 10863 and 10877
                                        (SOCKS); load_latency_decay
                                        19848-19849 (echo/REALITY)
udp_kernel_mem (manual)                 19630 (UDP echo), 10873 (SOCKS)
udp_perf (manual)                       19620 (UDP echo), 19621 (REALITY),
                                        19622 (core TLS fallback target),
                                        19623 (SOCKS)
transport_interop                       19720-19739 (base ports 19720, 19723,
                                        19726, 19729, 19732, 19735 each take
                                        three consecutive ports echo/transport/
                                        SOCKS; TLS target 19738; unbound dest
                                        19739)
reality_routes                          19680-19689
reality_compat                          19900-19914, 19923
proxy_compat                            19915-19922
udp_interop                             19690-19693
tls_interop                             19740-19763 (base ports 19740, 19743,
                                        19746, 19749, 19752, 19755, 19758,
                                        19761 each take three consecutive ports
                                        echo/transport/SOCKS)
xhttp_interop                           19240-19249, 19261, 19268, 19275,
                                        19400-19417, 19486-19489,
                                        19497-19499, 19830-19838, 19843,
                                        19850, 19865-19866
xudp_interop                            19511-19520, 19521, 19541-19547,
                                        19596-19598, 19851-19857, 10876
scripts/tproxy-steering.sh (manual)      no host ports; all listeners live
                                        inside the throwaway namespaces
                                        (dest 198.18.0.10/fd00:78::10 ports
                                        80/8080/9999, gateway 12345-12347;
                                        the gateway namespace never owns
                                        198.18.0.10)
```

Adding a file means claiming a free block here first.
