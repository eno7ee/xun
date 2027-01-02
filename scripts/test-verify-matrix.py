#!/usr/bin/env python3
"""Exercise verify.sh --matrix without running any cargo or network work."""

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest


def load_results_module():
    import importlib.util

    path = Path(__file__).resolve().parent / "verify-results.py"
    spec = importlib.util.spec_from_file_location("verify_results", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

SAMPLE = """# 兼容性测试方案

### 2.1 依赖版本

```yaml
xray-core: v1.2.3（pinned 互通二进制）
```

## 4. 版本化互通矩阵

> 矩阵针对 pinned 互通二进制 **v1.2.3**。

### 4.1 协议互通

| 行为面 | 用例 | 运行入口 |
|--------|------|----------|
| 已覆盖行为 | F01、F03 | `crates/xray-bin/tests/transport_interop.rs`（双向） |
| 未覆盖行为 | — | NOT-RUN（当前树无入口；实现见 `src/a.rs`） |
| 部分行为 | C01、C04 | C01 `interop.rs`；C04 NOT-RUN（无 e2e） |
| 无入口行为 | — | 无专用端到端运行用例 |

### 4.2 配置接受

| 行为面 | 运行入口 |
|--------|----------|
| 配置行为 | NOT-RUN（当前树无对应单测） |

### 4.3 错误行为

| 行为面 | 用例 | 运行入口 |
|--------|------|----------|
| 错误行为 | B01 触发面 | `src/auth.rs`（内联 `test_bad`）；回落 e2e NOT-RUN |
"""


class MatrixMode(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "repo"
        scripts = self.root / "scripts"
        scripts.mkdir(parents=True)
        source = Path(__file__).resolve().parent
        for name in ("verify.sh", "test-groups.sh", "verify-matrix.py"):
            shutil.copy(source / name, scripts)
        (self.root / "docs").mkdir()
        self.doc = self.root / "docs/06-compatibility.md"
        self.doc.write_text(SAMPLE, encoding="utf-8")
        self.env = dict(PATH=os.environ["PATH"], HOME=str(self.root))

    def run_verify(self, *args, ok=True):
        result = subprocess.run(
            ["scripts/verify.sh", *args],
            cwd=self.root,
            env=self.env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
        return result

    def test_json_is_structured_and_never_claims_execution(self):
        report = json.loads(self.run_verify("--matrix", "--json").stdout)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["pinned"], "v1.2.3")
        self.assertEqual(report["source"], "docs/06-compatibility.md")
        self.assertEqual(report["execution"], "none")
        self.assertEqual([g["id"] for g in report["groups"]], ["4.1", "4.2", "4.3"])
        items = [i for g in report["groups"] for i in g["items"]]
        by_surface = {i["surface"]: i for i in items}
        self.assertEqual(by_surface["已覆盖行为"]["coverage"], "entrypoint")
        self.assertEqual(by_surface["已覆盖行为"]["cases"], ["F01", "F03"])
        self.assertEqual(
            by_surface["已覆盖行为"]["entrypoints"],
            ["crates/xray-bin/tests/transport_interop.rs"],
        )
        self.assertTrue(by_surface["未覆盖行为"]["uncovered"])
        self.assertEqual(by_surface["未覆盖行为"]["entrypoints"], [])
        self.assertTrue(by_surface["部分行为"]["partial"])
        self.assertEqual(by_surface["部分行为"]["coverage"], "partial")
        self.assertTrue(by_surface["无入口行为"]["uncovered"])
        self.assertEqual(by_surface["配置行为"]["coverage"], "uncovered")
        self.assertEqual(by_surface["错误行为"]["cases"], ["B01 触发面"])
        self.assertEqual(
            by_surface["错误行为"]["entrypoints"], ["src/auth.rs", "test_bad"]
        )
        self.assertEqual(report["summary"], {
            "groups": 3,
            "items": 6,
            "entrypoint": 1,
            "partial": 2,
            "uncovered": 3,
        })
        self.assertNotIn("PASS", json.dumps(report))

    def test_human_output_without_json(self):
        output = self.run_verify("--matrix").stdout
        self.assertIn("matrix: schema_version=1 pinned=v1.2.3", output)
        self.assertIn("4.1 协议互通 (4)", output)
        self.assertIn("[partial] 部分行为", output)
        self.assertIn("[uncovered]", output)
        self.assertIn("C04 NOT-RUN", output)
        self.assertFalse(output.lstrip().startswith("{"))

    def test_matrix_rejects_gate_modifiers(self):
        for option in (
            "--profile=fast",
            "--profile=full",
            "--profile=perf",
            "--profile=release",
            "--profile=release-preflight",
            "--profile=ci",
            "--profile=musl",
            "--profile=container",
            "--crate=xray-bin",
            "--tag=v1",
            "--assets-dir=x",
            "--doctor",
            "--reuse-fast",
            "--list",
        ):
            result = self.run_verify("--matrix", option, "--json", ok=False)
            self.assertIn("--matrix", result.stderr)
        self.assertIn("--matrix", self.run_verify("--list", "--matrix", ok=False).stderr)

    def test_missing_doc_fails_loudly(self):
        self.doc.unlink()
        result = self.run_verify("--matrix", "--json", ok=False)
        self.assertIn("matrix:", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_empty_entry_and_missing_group_fail(self):
        self.doc.write_text(SAMPLE.replace("`interop.rs`", "unknown"), encoding="utf-8")
        result = self.run_verify("--matrix", "--json", ok=False)
        self.assertIn("missing test reference", result.stderr)
        self.doc.write_text(
            SAMPLE.replace("| 配置行为 | NOT-RUN（当前树无对应单测） |", "| 配置行为 |  |"),
            encoding="utf-8",
        )
        result = self.run_verify("--matrix", "--json", ok=False)
        self.assertIn("empty entry", result.stderr)
        self.doc.write_text(
            SAMPLE.replace("### 4.2 配置接受", "### 4.2 "),
            encoding="utf-8",
        )
        result = self.run_verify("--matrix", "--json", ok=False)
        self.assertIn("matrix:", result.stderr)
        self.doc.write_text(
            SAMPLE.replace(
                "### 4.2 配置接受\n\n| 行为面 | 运行入口 |\n|--------|----------|\n"
                "| 配置行为 | NOT-RUN（当前树无对应单测） |\n\n",
                "",
            ),
            encoding="utf-8",
        )
        result = self.run_verify("--matrix", "--json", ok=False)
        self.assertIn("missing groups: 4.2", result.stderr)


class RepositoryMatrix(unittest.TestCase):
    def test_repository_doc_marks_updated_and_uncovered_rows(self):
        root = Path(__file__).resolve().parent.parent
        result = subprocess.run(
            ["scripts/verify.sh", "--matrix", "--json"],
            cwd=root,
            text=True,
            capture_output=True,
            check=True,
        )
        report = json.loads(result.stdout)
        self.assertEqual(report["schema_version"], 1)
        self.assertRegex(report["pinned"], r"^v\d+\.\d+\.\d+")
        self.assertEqual([g["id"] for g in report["groups"]], ["4.1", "4.2", "4.3"])
        items = {
            item["surface"]: item
            for group in report["groups"]
            for item in group["items"]
        }
        self.assertEqual(items["Vision 流控（双向）"]["coverage"], "entrypoint")
        self.assertEqual(
            items["Vision 流控（双向）"]["entrypoints"],
            ["transport_interop.rs", "xudp_interop.rs"],
        )
        self.assertEqual(
            items["WebSocket / HTTPUpgrade（security=none 四臂）"]["coverage"],
            "entrypoint",
        )
        self.assertEqual(
            items["WebSocket / HTTPUpgrade（security=none 四臂）"]["entrypoints"],
            ["transport_interop.rs"],
        )
        certificates = items["临时证书与签名验证（含 ML-DSA-65）"]
        self.assertEqual(certificates["coverage"], "entrypoint")
        self.assertEqual(
            certificates["entrypoints"],
            ["xray-reality/tests/xray_rs_client_test.rs", "reality_compat.rs::signed_certificate_completes_handshake"],
        )
        tls = items["标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向）"]
        self.assertEqual(tls["coverage"], "entrypoint")
        self.assertEqual(tls["entrypoints"], ["xray-bin/tests/tls_interop.rs"])
        self.assertEqual(
            items["真实证书路径报错断连（rs 跳过 core 的 Spider 爬取）"]["coverage"],
            "entrypoint",
        )


TLS_TESTS = [
    "xray_rs_client_tcp_tls_through_xray_core_server",
    "xray_rs_client_ws_tls_through_xray_core_server",
    "xray_rs_client_httpupgrade_tls_through_xray_core_server",
    "xray_rs_client_xhttp_tls_through_xray_core_server",
    "xray_core_client_tcp_tls_through_xray_rs_server",
    "xray_core_client_ws_tls_through_xray_rs_server",
    "xray_core_client_httpupgrade_tls_through_xray_rs_server",
    "xray_core_client_xhttp_tls_through_xray_rs_server",
]

VISION_TESTS = [
    "xray_core_client_tcp_vision_through_xray_rs_server",
    "xray_rs_client_tcp_vision_through_xray_core_server",
]

WS_TESTS = [
    "xray_core_client_ws_through_xray_rs_server",
    "xray_rs_client_ws_through_xray_core_server",
    "xray_core_client_httpupgrade_through_xray_rs_server",
    "xray_rs_client_httpupgrade_through_xray_core_server",
]

XHTTP_TESTS = [
    "xray_core_client_xhttp_plain_through_xray_rs_server",
    "xray_rs_client_xhttp_plain_through_xray_core_server",
    "xray_core_client_xhttp_reality_through_xray_rs_server",
    "xray_rs_client_xhttp_reality_through_xray_core_server",
    "xray_rs_client_xhttp_reality_download_through_xray_core_server",
    "xray_rs_client_xhttp_plain_download_through_xray_core_server",
    "xhttp_plain_wrong_path_answers_404_like_xray_core",
    "xhttp_stream_up_survives_idle_beyond_server_heartbeat",
]

def _selectors(binary, names):
    return "、".join(f"`xray-bin/tests/{binary}::{name}`" for name in names)


RESULTS_SAMPLE = f"""# 兼容性测试方案

### 2.1 依赖版本

```yaml
xray-core: v1.2.3（pinned 互通二进制）
```

## 4. 版本化互通矩阵

### 4.1 协议互通

| 行为面 | 用例 | 运行入口 |
|--------|------|----------|
| Vision 流控（双向） | — | {_selectors("transport_interop.rs", VISION_TESTS)} |
| WebSocket / HTTPUpgrade（security=none 四臂） | — | {_selectors("transport_interop.rs", WS_TESTS)} |
| 标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向） | — | {_selectors("tls_interop.rs", TLS_TESTS)} |
| XHTTP（双向 + packet-up/downloadSettings 变体） | — | {_selectors("xhttp_interop.rs", XHTTP_TESTS)} |
| 真实资产对照 | — | {_selectors("geo_real_assets.rs", ["census_real_geo_assets"])} |

### 4.2 配置接受

| 行为面 | 运行入口 |
|--------|----------|
| 配置行为 | NOT-RUN（当前树无对应单测） |

### 4.3 错误行为

| 行为面 | 用例 | 运行入口 |
|--------|------|----------|
| 错误行为 | — | NOT-RUN（当前树无对应单测） |
"""

def rust_tests(names, ignored=()):
    lines = []
    for name in names:
        lines.append("#[test]")
        if name in ignored:
            lines.append('#[ignore = "manual"]')
        lines.append(f"fn {name}() {{}}")
    return "\n".join(lines) + "\n"


class VerifyResultsCollection(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "repo"
        scripts = self.root / "scripts"
        scripts.mkdir(parents=True)
        source = Path(__file__).resolve().parent
        for name in (
            "verify.sh", "check-interop.sh", "test-groups.sh", "verify-matrix.py",
            "verify-local.py", "verify-results.py", "verify-pinned.py",
        ):
            shutil.copy(source / name, scripts)
        (scripts / "check-hygiene.py").write_text("", encoding="utf-8")
        docs = self.root / "docs"
        docs.mkdir()
        (docs / "06-compatibility.md").write_text(RESULTS_SAMPLE, encoding="utf-8")
        tests_dir = self.root / "crates/xray-bin/tests"
        tests_dir.mkdir(parents=True)
        (tests_dir / "tls_interop.rs").write_text(rust_tests(TLS_TESTS), encoding="utf-8")
        (tests_dir / "transport_interop.rs").write_text(
            rust_tests(VISION_TESTS + WS_TESTS), encoding="utf-8"
        )
        (tests_dir / "xhttp_interop.rs").write_text(
            rust_tests(XHTTP_TESTS + ["xhttp_throughput_10mib"], ignored={"xhttp_throughput_10mib"}),
            encoding="utf-8",
        )
        (tests_dir / "geo_real_assets.rs").write_text(
            rust_tests(["census_real_geo_assets"], ignored={"census_real_geo_assets"}),
            encoding="utf-8",
        )
        self.bin_dir = self.base / "bin"
        self.bin_dir.mkdir()
        self.env = dict(
            PATH=f"{self.bin_dir}:{os.environ['PATH']}",
            HOME=str(self.base),
            GIT_CONFIG_NOSYSTEM="1",
        )
        self.core_dir = self.base / "core"
        self.core_dir.mkdir()
        core = self.core_dir / "xray"
        core.write_text('#!/bin/sh\necho "Xray 1.2.3"\n', encoding="utf-8")
        core.chmod(0o755)
        (self.core_dir / "VERSION.txt").write_text("Xray-core v1.2.3\n", encoding="utf-8")
        self.env["XRAY_CORE_BIN"] = str(core)
        self.fixture = self.base / "nextest.jsonl"
        self.write_fixture()
        cargo = self.bin_dir / "cargo"
        cargo.write_text("""#!/bin/sh
case "$*" in
  "fmt "*) exit "${FMT_RC:-0}" ;;
  *"nextest run"*)
    if [ -n "${NEXTEST_MUTATE_FILE:-}" ]; then
      printf '\n// mutated during verification\n' >> "$NEXTEST_MUTATE_FILE"
    fi
    if [ -n "${NEXTEST_MUTATE_PINNED:-}" ]; then
      printf 'Xray-core %s\n' "$NEXTEST_MUTATE_PINNED" > "$HOME/core/VERSION.txt"
    fi
    if [ -n "${NEXTEST_CREATE_DIR:-}" ]; then
      mkdir -p "$NEXTEST_CREATE_DIR"
    fi
    case "$*" in
      *"--message-format libtest-json-plus"*)
        [ ! -f "$HOME/nextest.jsonl" ] || cat "$HOME/nextest.jsonl"
        ;;
    esac
    exit "${NEXTEST_RC:-0}"
    ;;
esac
exit 0
""", encoding="utf-8")
        cargo.chmod(0o755)
        subprocess.run(["git", "init", "-q"], cwd=self.root, env=self.env, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=self.root, env=self.env, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=self.root, env=self.env, check=True)
        subprocess.run(["git", "add", "-A"], cwd=self.root, env=self.env, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "fixture"], cwd=self.root, env=self.env, check=True)
        self.results = self.base / "results.json"

    def suite_record(self, binary, event, **extra):
        record = {
            "type": "suite",
            "event": event,
            "nextest": {
                "crate": "xray-bin",
                "test_binary": binary,
                "kind": "test",
            },
        }
        record.update(extra)
        return record

    def nextest_test_record(self, binary, name, event, terminal=False):
        record = {
            "type": "test",
            "event": event,
            "name": f"xray-bin::{binary}${name}",
        }
        if terminal:
            record["stdout"] = "SENSITIVE_LOG_SHOULD_NOT_BE_STORED"
        return record

    def write_fixture(self, overrides=None, omits=()):
        overrides = overrides or {}
        suites = [
            ("tls_interop", TLS_TESTS),
            ("transport_interop", VISION_TESTS + WS_TESTS),
            ("xhttp_interop", XHTTP_TESTS + ["xhttp_throughput_10mib"]),
        ]
        lines = []
        for binary, names in suites:
            lines.append(self.suite_record(binary, "started", test_count=len(names)))
        events = []
        passed_counts = {}
        failed_counts = {}
        ignored_counts = {}
        for index in range(max(len(names) for _, names in suites)):
            for binary, names in suites:
                if index >= len(names):
                    continue
                name = names[index]
                key = f"{binary}::{name}"
                if key in omits or name in omits:
                    continue
                event = overrides.get(key)
                if event is None:
                    event = "ignored" if name == "xhttp_throughput_10mib" else "ok"
                if event == "started":
                    events.append(self.nextest_test_record(binary, name, "started"))
                elif event == "ignored":
                    events.append(self.nextest_test_record(binary, name, "started"))
                    ignored_counts[binary] = ignored_counts.get(binary, 0) + 1
                else:
                    events.append(self.nextest_test_record(binary, name, "started"))
                    events.append(self.nextest_test_record(binary, name, event, terminal=True))
                    if event in ("ok", "passed", "pass"):
                        passed_counts[binary] = passed_counts.get(binary, 0) + 1
                    elif event in ("failed", "fail", "timeout", "leak", "error"):
                        failed_counts[binary] = failed_counts.get(binary, 0) + 1
                    elif event in ("ignored", "skipped", "skip"):
                        ignored_counts[binary] = ignored_counts.get(binary, 0) + 1
        lines.extend(events)
        for binary, names in suites:
            failed = failed_counts.get(binary, 0)
            lines.append(
                self.suite_record(
                    binary,
                    "ok" if failed == 0 else "failed",
                    passed=passed_counts.get(binary, 0),
                    failed=failed,
                    ignored=ignored_counts.get(binary, 0),
                    measured=0,
                    filtered_out=0,
                )
            )
        self.fixture.write_text(
            "\n".join(json.dumps(line) for line in lines) + "\n", encoding="utf-8"
        )

    def run_verify(self, *args, ok=True, extra_env=None):
        env = dict(self.env)
        if extra_env:
            env.update(extra_env)
        result = subprocess.run(
            ["scripts/verify.sh", *args],
            cwd=self.root,
            env=env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
        return result

    def run_matrix(self, ok=True):
        result = self.run_verify(
            "--matrix", f"--results={self.results}", "--json", ok=ok
        )
        return json.loads(result.stdout)

    def items(self, report):
        return {
            item["surface"]: item
            for group in report["groups"]
            for item in group["items"]
        }

    def test_full_collects_results_and_matrix_scopes_rows(self):
        result = self.run_verify(
            "--profile=full", f"--results={self.results}", "--json"
        )
        summary = json.loads(result.stdout)
        self.assertEqual(summary["fast"], "PASS")
        self.assertEqual(summary["interop"], "PASS")
        self.assertEqual(summary["status"], "PASS")
        raw = self.results.read_text(encoding="utf-8")
        self.assertNotIn("SENSITIVE_LOG_SHOULD_NOT_BE_STORED", raw)
        data = json.loads(raw)
        self.assertEqual(
            data["platform"], f"{platform.system().lower()}-{platform.machine().lower()}"
        )
        head = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=self.root, text=True
        ).strip()
        self.assertEqual(data["git_head"], head)
        self.assertTrue(data["worktree_digest"])
        self.assertEqual(data["pinned"], "v1.2.3")
        core = self.core_dir / "xray"
        self.assertEqual(
            data["core_sha256"], hashlib.sha256(core.read_bytes()).hexdigest()
        )
        by_id = {entry["id"]: entry for entry in data["tests"]}
        for name in TLS_TESTS:
            self.assertEqual(
                by_id[f"xray-bin/tests/tls_interop.rs::{name}"]["status"], "PASS"
            )
        self.assertEqual(
            by_id["xray-bin/tests/xhttp_interop.rs::xhttp_throughput_10mib"]["status"],
            "SKIP",
        )
        loaded = load_results_module().load_results(self.results)
        self.assertEqual(loaded["profile"], "full")
        self.assertEqual(loaded["gate_status"], "PASS")
        self.assertEqual(loaded["core_sha256"], data["core_sha256"])

        report = self.run_matrix()
        self.assertTrue(report["execution"]["fresh"])
        self.assertFalse(report["execution"]["stale"])
        self.assertEqual(report["execution"]["stale_reasons"], [])
        items = self.items(report)
        tls = items["标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向）"]
        self.assertEqual(tls["status"], "PASS")
        self.assertEqual(len(tls["tests"]), 8)
        self.assertTrue(all(test["status"] == "PASS" for test in tls["tests"]))
        vision = items["Vision 流控（双向）"]
        self.assertEqual(vision["status"], "PASS")
        self.assertEqual(len(vision["tests"]), 2)
        ws = items["WebSocket / HTTPUpgrade（security=none 四臂）"]
        self.assertEqual(ws["status"], "PASS")
        self.assertEqual(len(ws["tests"]), 4)
        xhttp = items["XHTTP（双向 + packet-up/downloadSettings 变体）"]
        self.assertEqual(xhttp["status"], "PASS")
        self.assertEqual(len(xhttp["tests"]), 8)
        geo = items["真实资产对照"]
        self.assertEqual(geo["status"], "NOT-RUN")
        summary = report["execution"]["summary"]
        self.assertEqual(summary["items"], 7)
        self.assertEqual(summary["PASS"], 4)
        self.assertEqual(summary["NOT-RUN"], 3)
        self.assertFalse(report["execution"]["all_passed"])

    def test_partial_or_unmatched_results_never_pass(self):
        self.run_verify("--profile=full", f"--results={self.results}", "--json")
        data = json.loads(self.results.read_text(encoding="utf-8"))
        data["tests"] = [
            entry for entry in data["tests"]
            if not (
                entry["path"] == "xray-bin/tests/tls_interop.rs"
                and entry["name"] in TLS_TESTS[:4]
            )
        ]
        self.results.write_text(json.dumps(data), encoding="utf-8")
        report = self.run_matrix()
        tls = self.items(report)["标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向）"]
        self.assertNotEqual(tls["status"], "PASS")
        self.assertEqual(tls["status"], "NOT-RUN")
        self.assertEqual(len(tls["tests"]), 8)
        self.assertEqual(
            sum(1 for test in tls["tests"] if test["status"] == "NOT-RUN"), 4
        )
        self.assertFalse(report["execution"]["all_passed"])
        self.assertGreaterEqual(report["execution"]["summary"]["NOT-RUN"], 1)

        self.run_verify("--profile=full", f"--results={self.results}", "--json")
        data = json.loads(self.results.read_text(encoding="utf-8"))
        for entry in data["tests"]:
            if entry["name"] == TLS_TESTS[0]:
                entry["id"] = "xray-bin/tests/tls_interop.rs::unknown_test"
                entry["name"] = "unknown_test"
        self.results.write_text(json.dumps(data), encoding="utf-8")
        report = self.run_matrix()
        tls = self.items(report)["标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向）"]
        self.assertNotEqual(tls["status"], "PASS")
        self.assertEqual(report["execution"]["summary"]["unmatched_tests"], 2)

    def test_status_mapping_and_stale_metadata(self):
        self.run_verify("--profile=full", f"--results={self.results}", "--json")
        original = json.loads(self.results.read_text(encoding="utf-8"))
        for status in ("FAIL", "SKIP", "NOT-RUN", "STALE"):
            data = json.loads(json.dumps(original))
            for entry in data["tests"]:
                if entry["path"] == "xray-bin/tests/tls_interop.rs":
                    entry["status"] = status
            self.results.write_text(json.dumps(data), encoding="utf-8")
            report = self.run_matrix()
            tls = self.items(report)["标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向）"]
            self.assertEqual(tls["status"], status)
            self.assertNotEqual(tls["status"], "PASS")
            self.assertTrue(all(test["status"] == status for test in tls["tests"]))

        for key, value, reason in (
            ("platform", "other-arch", "platform"),
            ("git_head", "0" * 40, "git_head"),
            ("worktree_digest", "0" * 64, "worktree"),
            ("pinned", "v9.9.9", "pinned"),
        ):
            data = json.loads(json.dumps(original))
            data[key] = value
            self.results.write_text(json.dumps(data), encoding="utf-8")
            report = self.run_matrix()
            self.assertFalse(report["execution"]["fresh"])
            self.assertIn(reason, report["execution"]["stale_reasons"])
            tls = self.items(report)["标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向）"]
            self.assertEqual(tls["status"], "STALE")
            self.assertFalse(report["execution"]["all_passed"])

    def test_worktree_change_makes_results_stale(self):
        self.run_verify("--profile=full", f"--results={self.results}", "--json")
        tracked = self.root / "crates/xray-bin/tests/tls_interop.rs"
        tracked.write_text(tracked.read_text(encoding="utf-8") + "\n// changed\n", encoding="utf-8")
        report = self.run_matrix()
        self.assertFalse(report["execution"]["fresh"])
        self.assertIn("worktree", report["execution"]["stale_reasons"])
        tls = self.items(report)["标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向）"]
        self.assertEqual(tls["status"], "STALE")

    def test_pre_test_failure_is_not_masked_by_empty_results(self):
        result = self.run_verify(
            "--profile=full", f"--results={self.results}", "--json",
            ok=False, extra_env={"FMT_RC": "1"},
        )
        summary = json.loads(result.stdout)
        self.assertEqual(summary["failed_layer"], "fast")
        self.assertEqual(summary["failed_step"], "fmt")
        self.assertEqual(summary["error_code"], "FMT_FAILED")
        self.assertFalse(self.results.exists())

    def test_results_option_does_not_change_gate_failure(self):
        self.write_fixture(overrides={f"tls_interop::{TLS_TESTS[0]}": "failed"})
        result = self.run_verify(
            "--profile=full", f"--results={self.results}", "--json",
            ok=False, extra_env={"NEXTEST_RC": "1"},
        )
        summary = json.loads(result.stdout)
        self.assertEqual(summary["status"], "FAIL")
        self.assertEqual(summary["fast"], "FAIL")
        self.assertTrue(summary["failed_layer"])
        self.assertTrue(summary["failed_step"])
        self.assertTrue(summary["error_code"])
        self.assertTrue(self.results.exists())


    def test_results_path_cannot_overwrite_source_and_temps_cleaned(self):
        tracked = self.root / "crates/xray-bin/tests/tls_interop.rs"
        before = tracked.read_text(encoding="utf-8")
        result = self.run_verify(
            "--profile=full", f"--results={tracked}", "--json", ok=False
        )
        summary = json.loads(result.stdout)
        self.assertEqual(summary["failed_layer"], "arguments")
        self.assertEqual(summary["error_code"], "INVALID_RESULTS_PATH")
        self.assertEqual(tracked.read_text(encoding="utf-8"), before)
        self.assertEqual(list(self.base.glob(".*.tmp.*")), [])
        self.assertEqual(list(tracked.parent.glob(".*.tmp.*")), [])

    def test_external_paths_and_symlinks_only_overwrite_same_report(self):
        outside = self.base / "outside.txt"
        outside.write_text("keep-this-content", encoding="utf-8")
        result = self.run_verify(
            "--profile=full", f"--results={outside}", "--json", ok=False
        )
        summary = json.loads(result.stdout)
        self.assertEqual(summary["failed_layer"], "arguments")
        self.assertEqual(summary["error_code"], "INVALID_RESULTS_PATH")
        self.assertEqual(outside.read_text(encoding="utf-8"), "keep-this-content")

        link = self.root / "result-link.json"
        link.symlink_to(outside)
        result = self.run_verify(
            "--profile=full", f"--results={link}", "--json", ok=False
        )
        summary = json.loads(result.stdout)
        self.assertEqual(summary["error_code"], "INVALID_RESULTS_PATH")
        self.assertEqual(outside.read_text(encoding="utf-8"), "keep-this-content")
        self.assertTrue(link.is_symlink())

        outside_dir = self.base / "outside-dir"
        outside_dir.mkdir()
        link_dir = self.root / "outside-link"
        link_dir.symlink_to(outside_dir)
        result = self.run_verify(
            "--profile=full", f"--results={link_dir / 'results.json'}", "--json", ok=False
        )
        summary = json.loads(result.stdout)
        self.assertEqual(summary["error_code"], "INVALID_RESULTS_PATH")
        self.assertEqual(list(outside_dir.iterdir()), [])

        new_results = self.base / "new-parent" / "results.json"
        self.run_verify("--profile=full", f"--results={new_results}", "--json")
        self.assertTrue(new_results.is_file())

    def test_metadata_change_during_run_fails_structured(self):
        tracked = self.root / "crates/xray-bin/tests/tls_interop.rs"
        cases = (
            ("worktree", {"NEXTEST_MUTATE_FILE": str(tracked)}),
            ("pinned", {"NEXTEST_MUTATE_PINNED": "v9.9.9"}),
        )
        for label, extra_env in cases:
            with self.subTest(label=label):
                results = self.base / f"mutated-{label}.json"
                result = self.run_verify(
                    "--profile=full", f"--results={results}", "--json",
                    ok=False, extra_env=extra_env,
                )
                summary = json.loads(result.stdout)
                self.assertEqual(summary["status"], "FAIL")
                self.assertIn("repository metadata changed during verification", summary["detail"])
                if label == "pinned":
                    self.assertEqual(summary["interop"], "FAIL")
                    self.assertEqual(summary["failed_layer"], "interop")
                    self.assertEqual(summary["failed_step"], "check_interop")
                    self.assertEqual(summary["error_code"], "INTEROP_FAILED")
                else:
                    self.assertEqual(summary["interop"], "PASS")
                    self.assertEqual(summary["failed_layer"], "results")
                    self.assertEqual(summary["failed_step"], "collect_results")
                    self.assertEqual(summary["error_code"], "RESULTS_COLLECTION_FAILED")
                self.assertFalse(results.exists())

    def test_empty_results_and_write_failure_structured(self):
        valid_results = self.base / "empty-results.json"
        self.run_verify(
            "--profile=full", f"--results={valid_results}", "--json"
        )
        old_report = valid_results.read_text(encoding="utf-8")
        self.fixture.write_text("", encoding="utf-8")
        result = self.run_verify(
            "--profile=full", f"--results={valid_results}", "--json", ok=False
        )
        summary = json.loads(result.stdout)
        self.assertEqual(summary["status"], "FAIL")
        self.assertEqual(summary["failed_layer"], "results")
        self.assertEqual(summary["error_code"], "RESULTS_COLLECTION_FAILED")
        self.assertEqual(valid_results.read_text(encoding="utf-8"), old_report)

        self.write_fixture()
        target = self.base / "dir-results.json"
        result = self.run_verify(
            "--profile=full", f"--results={target}", "--json",
            ok=False, extra_env={"NEXTEST_CREATE_DIR": str(target)},
        )
        summary = json.loads(result.stdout)
        self.assertEqual(summary["failed_layer"], "results")
        self.assertEqual(summary["error_code"], "RESULTS_COLLECTION_FAILED")
        self.assertTrue(target.is_dir())

        result = self.run_verify(
            "--profile=full", f"--results={self.base / 'tmp-missing.json'}", "--json",
            ok=False, extra_env={"TMPDIR": str(self.base / "missing-tmpdir")},
        )
        summary = json.loads(result.stdout)
        self.assertEqual(summary["failed_layer"], "results")
        self.assertEqual(summary["error_code"], "RESULTS_WORKSPACE_UNAVAILABLE")
        self.assertEqual(len(result.stdout.strip().splitlines()), 1)

    def test_results_env_rejects_external_peer(self):
        result = self.run_verify(
            "--profile=full", f"--results={self.results}", "--json", ok=False,
            extra_env={"XRAY_REALITY_SERVER_ADDR": "127.0.0.1:443"},
        )
        summary = json.loads(result.stdout)
        self.assertEqual(summary["failed_layer"], "arguments")
        self.assertEqual(summary["error_code"], "EXTERNAL_REALITY_SERVER")
        self.assertFalse(self.results.exists())

        result = self.run_verify(
            "--profile=full", f"--results={self.results}", "--json", ok=False,
            extra_env={"XRAY_BIN": str(self.base / "other-xray")},
        )
        summary = json.loads(result.stdout)
        self.assertEqual(summary["failed_layer"], "arguments")
        self.assertEqual(summary["error_code"], "XRAY_BIN_MISMATCH")
        self.assertFalse(self.results.exists())

    def test_results_temp_inside_repo_is_excluded_and_cleaned(self):
        repo_tmp = self.root / "tmp-work"
        repo_tmp.mkdir()
        keep = repo_tmp / "keep.txt"
        keep.write_text("not a temporary result file\n", encoding="utf-8")
        self.run_verify(
            "--profile=full", f"--results={self.results}", "--json",
            extra_env={"TMPDIR": str(repo_tmp)},
        )
        self.assertEqual([path.name for path in repo_tmp.iterdir()], ["keep.txt"])
        data = json.loads(self.results.read_text(encoding="utf-8"))
        module = load_results_module()
        self.assertEqual(
            data["worktree_digest"],
            module.worktree_digest(self.root, exclude=[self.results]),
        )
        report = self.run_matrix()
        self.assertTrue(report["execution"]["fresh"])

    def test_core_sha256_and_load_results_validation(self):
        module = load_results_module()
        self.assertEqual(module.core_sha256(""), "")
        self.assertEqual(module.core_sha256(str(self.base / "missing")), "")
        core = self.core_dir / "xray"
        self.assertEqual(
            module.core_sha256(str(core)),
            hashlib.sha256(core.read_bytes()).hexdigest(),
        )
        payload = {
            "schema_version": 1,
            "kind": "xun-verify-results",
            "profile": "full",
            "gate_status": "PASS",
            "platform": "linux-x86_64",
            "git_head": "0" * 40,
            "worktree_digest": "0" * 64,
            "pinned": "v1.2.3",
            "core_sha256": "",
            "tests": [{
                "id": "xray-bin/tests/tls_interop.rs::sample",
                "name": "sample",
                "path": "xray-bin/tests/tls_interop.rs",
                "binary_id": "xray-bin::tls_interop",
                "package": "xray-bin",
                "status": "PASS",
            }],
        }
        artifact = self.base / "artifact.json"
        artifact.write_text(json.dumps(payload), encoding="utf-8")
        loaded = module.load_results(artifact)
        self.assertEqual(loaded["profile"], "full")
        self.assertEqual(loaded["gate_status"], "PASS")
        self.assertEqual(loaded["core_sha256"], "")

        def mutated(mutator):
            data = json.loads(json.dumps(payload))
            mutator(data)
            artifact.write_text(json.dumps(data), encoding="utf-8")
            return artifact

        cases = [
            lambda d: d.update(profile="fast"),
            lambda d: d.update(gate_status="SKIP"),
            lambda d: d.update(core_sha256=None),
            lambda d: d.update(tests=[]),
            lambda d: d["tests"][0].update(id="wrong::sample"),
            lambda d: d["tests"][0].update(path="./xray-bin/tests/tls_interop.rs"),
            lambda d: d["tests"][0].update(path="../outside.rs"),
            lambda d: d["tests"][0].update(status="pass"),
        ]
        for index, case in enumerate(cases):
            with self.subTest(case=index):
                with self.assertRaises(ValueError):
                    module.load_results(mutated(case))

    def test_nextest_parser_actual_stream_shape(self):
        module = load_results_module()
        fragments = self.base / "parser-fragments"
        fragments.mkdir()
        meta_lib = {"crate": "xun-vr-sample", "test_binary": "xun_vr_sample", "kind": "lib"}
        meta_test = {"crate": "xun-vr-sample", "test_binary": "integration", "kind": "test"}
        records = [
            {"type": "suite", "event": "started", "test_count": 2, "nextest": meta_lib},
            {"type": "test", "event": "started", "name": "xun-vr-sample::xun_vr_sample$lib_ignored"},
            {"type": "suite", "event": "ok", "ignored": 1, "nextest": meta_lib},
            {"type": "suite", "event": "started", "test_count": 1, "nextest": meta_test},
            {"type": "test", "event": "started", "name": "xun-vr-sample::integration$integration_fails"},
            {"type": "suite", "event": "started", "test_count": 2, "nextest": meta_lib},
            {"type": "test", "event": "started", "name": "xun-vr-sample::xun_vr_sample$module::lib_passes"},
            {"type": "test", "event": "ok", "name": "xun-vr-sample::xun_vr_sample$module::lib_passes"},
            {"type": "suite", "event": "ok", "passed": 1, "ignored": 1, "nextest": meta_lib},
            {
                "type": "test",
                "event": "failed",
                "name": "xun-vr-sample::integration$integration_fails",
                "stdout": "SENSITIVE_RAW_LOG",
            },
            {"type": "suite", "event": "failed", "failed": 1, "ignored": 0, "nextest": meta_test},
        ]
        (fragments / "raw.jsonl").write_text(
            "\n".join(json.dumps(record) for record in records) + "\n",
            encoding="utf-8",
        )
        entries = module.parse_nextest_fragments(fragments, self.root)
        by_id = {entry["id"]: entry for entry in entries}
        self.assertEqual(len(entries), 3)
        self.assertEqual(
            by_id["xun-vr-sample/src/lib.rs::lib_ignored"]["status"], "SKIP"
        )
        self.assertEqual(
            by_id["xun-vr-sample/src/lib.rs::module::lib_passes"]["status"], "PASS"
        )
        self.assertEqual(
            by_id["xun-vr-sample/tests/integration.rs::integration_fails"]["status"],
            "FAIL",
        )
        self.assertNotIn("SENSITIVE_RAW_LOG", json.dumps(entries))

    def test_nextest_parser_duplicate_names_and_real_not_run(self):
        module = load_results_module()
        fragments = self.base / "parser-duplicates"
        fragments.mkdir()
        meta_lib = {"crate": "xun-vr-sample", "test_binary": "shared_lib", "kind": "lib"}
        meta_test = {"crate": "xun-vr-sample", "test_binary": "shared_test", "kind": "test"}
        records = [
            {"type": "suite", "event": "started", "test_count": 1, "nextest": meta_lib},
            {"type": "test", "event": "started", "name": "xun-vr-sample::shared_lib$shared"},
            {"type": "suite", "event": "ok", "ignored": 0, "nextest": meta_lib},
            {"type": "suite", "event": "started", "test_count": 1, "nextest": meta_test},
            {"type": "test", "event": "started", "name": "xun-vr-sample::shared_test$shared"},
            {"type": "test", "event": "ok", "name": "xun-vr-sample::shared_test$shared"},
            {"type": "test", "event": "ok", "name": "xun-vr-sample::shared_test$shared"},
            {"type": "suite", "event": "ok", "passed": 1, "ignored": 0, "nextest": meta_test},
        ]
        (fragments / "raw.jsonl").write_text(
            "\n".join(json.dumps(record) for record in records) + "\n",
            encoding="utf-8",
        )
        entries = module.parse_nextest_fragments(fragments, self.root)
        by_id = {entry["id"]: entry for entry in entries}
        self.assertEqual(len(entries), 2)
        self.assertEqual(
            by_id["xun-vr-sample/src/lib.rs::shared"]["status"], "NOT-RUN"
        )
        self.assertEqual(
            by_id["xun-vr-sample/tests/shared_test.rs::shared"]["status"], "PASS"
        )

    def test_check_interop_json_is_single_object_on_missing_asset(self):
        env = dict(self.env)
        env["XRAY_CORE_BIN"] = str(self.base / "missing-xray")
        result = subprocess.run(
            [
                "scripts/check-interop.sh", "--on-missing-asset=not-run", "--json",
            ],
            cwd=self.root,
            env=env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "NOT-RUN")
        self.assertEqual(report["mode"], "exploratory")
        self.assertEqual(report["error_code"], "MISSING_ASSET")
        self.assertEqual(len(result.stdout.strip().splitlines()), 1)
        result = subprocess.run(
            ["scripts/check-interop.sh", "--on-missing-asset=skip", "--json"],
            cwd=self.root, env=env, text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "SKIP")

    def assert_precondition_failure(self, args, extra_env, layer, step, code):
        result = self.run_verify(*args, "--json", ok=False, extra_env=extra_env)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["status"], "FAIL")
        self.assertEqual(summary["failed_layer"], layer)
        self.assertEqual(summary["failed_step"], step)
        self.assertEqual(summary["error_code"], code)
        return summary

    def test_pinned_precondition_shared_by_full_release_and_collection(self):
        modes = (
            ("--profile=full", ()),
            ("--profile=release", ("--tag=v1.2.3",)),
            ("--profile=full", (f"--results={self.results}",)),
        )
        version_file = self.core_dir / "VERSION.txt"
        core = self.core_dir / "xray"
        registered = version_file.read_text(encoding="utf-8")
        binary = core.read_text(encoding="utf-8")

        for name, field, layer, code in (
            ("registered mismatch", "VERSION.txt", "interop", "VERSION_MISMATCH"),
            ("actual mismatch", "binary", "interop", "VERSION_MISMATCH"),
            ("docs pinned mismatch", "docs", "interop", "VERSION_MISMATCH"),
            ("xray_bin mismatch", "env", "arguments", "XRAY_BIN_MISMATCH"),
            ("external peer", "env", "arguments", "EXTERNAL_REALITY_SERVER"),
        ):
            with self.subTest(case=name):
                version_file.write_text(registered, encoding="utf-8")
                core.write_text(binary, encoding="utf-8")
                doc = self.root / "docs/06-compatibility.md"
                doc.write_text(RESULTS_SAMPLE, encoding="utf-8")
                extra = None
                if field == "VERSION.txt":
                    version_file.write_text("Xray-core v9.9.9\n", encoding="utf-8")
                elif field == "binary":
                    core.write_text('#!/bin/sh\necho "Xray 9.9.9"\n', encoding="utf-8")
                    core.chmod(0o755)
                elif field == "docs":
                    doc.write_text(
                        RESULTS_SAMPLE.replace("v1.2.3", "v9.9.9"), encoding="utf-8"
                    )
                elif name == "xray_bin mismatch":
                    extra = {"XRAY_BIN": str(self.base / "other-xray")}
                else:
                    extra = {"XRAY_REALITY_SERVER_ADDR": "127.0.0.1:443"}
                for args, suffix in modes:
                    with self.subTest(mode=args):
                        expected_layer = layer
                        expected_step = "asset_check" if layer == "interop" else (
                            "validate_pinned_env"
                        )
                        summary = self.assert_precondition_failure(
                            (args, *suffix), extra, expected_layer, expected_step, code
                        )
                        self.assertEqual(
                            summary["interop"],
                            "FAIL" if expected_layer == "interop" else "NOT-RUN",
                        )
                        self.assertNotIn("interop test run", summary["detail"])
                        if f"--results={self.results}" in suffix:
                            self.assertFalse(self.results.exists())

    def test_pinned_version_command_nonzero_fails_with_matching_output(self):
        core = self.core_dir / "xray"
        core.write_text('#!/bin/sh\necho "Xray 1.2.3"\nexit 7\n', encoding="utf-8")
        core.chmod(0o755)
        result = subprocess.run(
            ["scripts/check-interop.sh", "--json"],
            cwd=self.root, env=self.env, text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(result.stdout.strip().splitlines()), 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["error_code"], "VERSION_MISMATCH")
        self.assertIn("version command failed (exit 7)", report["detail"])
        summary = json.loads(
            self.run_verify("--profile=full", "--json", ok=False).stdout
        )
        self.assertEqual(summary["failed_layer"], "interop")
        self.assertEqual(summary["error_code"], "VERSION_MISMATCH")

    def test_check_interop_rejects_mismatch_and_mismatched_env(self):
        version_file = self.core_dir / "VERSION.txt"
        version_file.write_text("Xray-core v9.9.9\n", encoding="utf-8")
        result = subprocess.run(
            ["scripts/check-interop.sh", "--json"],
            cwd=self.root, env=self.env, text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(result.stdout.strip().splitlines()), 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["error_code"], "VERSION_MISMATCH")
        self.assertEqual(report["failed_step"], "asset_check")

        version_file.write_text("Xray-core v1.2.3\n", encoding="utf-8")
        env = dict(self.env)
        env["XRAY_BIN"] = str(self.base / "other-xray")
        result = subprocess.run(
            ["scripts/check-interop.sh", "--json"],
            cwd=self.root, env=env, text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["error_code"], "XRAY_BIN_MISMATCH")

        env = dict(self.env)
        env["XRAY_REALITY_SERVER_ADDR"] = "127.0.0.1:443"
        result = subprocess.run(
            ["scripts/check-interop.sh", "--on-missing-asset=skip", "--json"],
            cwd=self.root, env=env, text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["error_code"], "EXTERNAL_REALITY_SERVER")

        result = subprocess.run(
            ["scripts/check-interop.sh", "--json"],
            cwd=self.root, env=self.env, text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["mode"], "gate")
        self.assertEqual(report["pinned"], "1.2.3")
        self.assertEqual(report["actual"], "1.2.3")


if __name__ == "__main__":
    unittest.main()
