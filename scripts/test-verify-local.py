"""Exercise verify.sh in an isolated checkout without compiling the workspace."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class LocalVerification(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.base = base
        source = Path(__file__).resolve().parent
        self.root = base / "repo"
        self.env = dict(PATH=f"{base}:{os.environ['PATH']}", HOME=str(base))
        subprocess.run(["git", "clone", "-q", "--shared", "--no-checkout", source.parent, self.root],
                       check=True, env=self.env)
        scripts = self.root / "scripts"
        scripts.mkdir()
        for name in (
            "verify.sh", "verify-local.py", "test-groups.sh", "verify-pinned.py",
            "verify-results.py",
        ):
            shutil.copy(source / name, scripts)
        (scripts / "check-hygiene.py").touch()
        self.input = self.root / "rust-toolchain.toml"
        self.input.write_text('channel = "1.2.3"\n')
        self.receipt = self.root / ".git/xun-local-fast"
        self.trace = base / "trace"
        self.soak_trace = base / "soak-trace"
        self.script_trace = base / "script-trace"
        self.docker_trace = base / "docker-trace"
        for name in ("cc", "rustc", "rustdoc", "cargo"):
            tool = base / name
            tool.write_text("""#!/bin/sh
case "$*" in
  -vV) echo 'rustc 1.2.3 (test)' ;;
  metadata*) echo '{"workspace_members":["a","b"],"packages":[{"id":"a","name":"xray-reality"},{"id":"b","name":"xray-bin"}]}' ;;
  *--version) echo "version ${VERSION:-1}" ;;
  *) echo "$*" >> "$HOME/trace"
     case "$*" in
       *"test(=soak_long_run)"*) printf '%s\\n' "${SOAK_SECS:-}" >> "$HOME/soak-trace" ;;
       nextest*) echo " Summary [ 0.01s] ${SUMMARY:-2 tests run: 2 passed, 1 skipped}" >&2 ;;
     esac
     if [ -n "${CARGO_FAIL_MATCH:-}" ]; then
       case "$*" in *"$CARGO_FAIL_MATCH"*) exit 1 ;; esac
     fi
     [ ! -f "$HOME/change" ] || echo changed >> during
     [ ! -f "$HOME/fail" ] ;;
esac
""")
            tool.chmod(0o755)
        docker = base / "docker"
        docker.write_text("""#!/bin/sh
echo "$*" >> "$HOME/docker-trace"
if [ "$*" = "compose version" ]; then exit "${COMPOSE_VERSION_RC:-0}"; fi
[ -z "${DOCKER_RC:-}" ] || exit "$DOCKER_RC"
""")
        docker.chmod(0o755)
        for name in (
            "test-verify-local.py", "test-verify-matrix.py", "test-results-mapping.py",
            "test-release-candidate.py",
        ):
            stub = scripts / name
            stub.write_text("""import os, sys
name = os.path.basename(__file__)
with open(os.path.join(os.environ["HOME"], "script-trace"), "a") as handle:
    handle.write(name + "\\n")
sys.exit(1 if name in os.environ.get("STUB_FAIL", "").split(",") else 0)
""")
        for name in ("test-tproxy-steering.sh", "test-pre-push.sh", "test-release.sh"):
            stub = scripts / name
            stub.write_text("""#!/bin/sh
name=$(basename "$0")
printf '%s\\n' "$name" >> "$HOME/script-trace"
case ",${STUB_FAIL:-}," in *",$name,"*) exit 1 ;; esac
""")
            stub.chmod(0o755)

    def verify(self, *args, ok=True, **extra):
        result = subprocess.run(["scripts/verify.sh", "--json", *args], cwd=self.root,
                                env={**self.env, **extra}, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
        return json.loads(result.stdout) if result.stdout else None

    def clear_traces(self):
        for path in (self.trace, self.soak_trace):
            if path.exists():
                path.unlink()

    def soak_secs(self):
        if not self.soak_trace.exists():
            return []
        return self.soak_trace.read_text().splitlines()

    def test_doctor_is_not_a_gate(self):
        self.assertEqual(self.verify("--doctor")["status"], "PASS")
        report = self.verify("--doctor", "--profile=ci", COMPOSE_VERSION_RC="1", ok=False)
        self.assertEqual(report["target_profile"], "ci")
        self.assertIn("docker compose version", report["failed"])
        self.input.write_text('channel = "9.9.9"')
        self.assertIn("rust-toolchain.toml", self.verify("--doctor", ok=False)["failed"])
        self.assertFalse(self.trace.exists())
        self.assertFalse(self.receipt.exists())

    def test_only_explicit_matching_workspace_pass_is_reused(self):
        self.assertEqual(self.verify("--reuse-fast")["fast"], "PASS")
        first = self.trace.read_text()
        self.assertIn("nextest run", first)
        reused = self.verify("--reuse-fast")
        self.assertEqual(reused["fast"], "REUSED")
        self.assertIsNone(reused["tests"])
        self.assertEqual(self.trace.read_text(), first)
        self.assertEqual(self.verify()["fast"], "PASS")
        self.assertEqual(self.trace.read_text(), first * 2)
        for value in ("abc", "def"):
            (self.root / "new file").write_text(value)
            self.assertEqual(self.verify("--reuse-fast")["fast"], "PASS")
        self.assertEqual(self.verify("--reuse-fast", RUSTFLAGS="changed")["fast"], "PASS")
        self.input.write_text('channel = "1.2.3"\n\n')
        self.assertEqual(self.verify("--reuse-fast", RUSTFLAGS="changed")["fast"], "PASS")
        subprocess.run(["git", "add", "rust-toolchain.toml"], cwd=self.root, env=self.env, check=True)
        self.assertEqual(self.verify("--reuse-fast", RUSTFLAGS="changed")["fast"], "PASS")

    def test_fresh_failure_invalidates_earlier_pass(self):
        self.verify("--reuse-fast")
        (self.trace.parent / "fail").touch()
        self.assertEqual(self.verify(ok=False)["fast"], "FAIL")
        self.assertEqual(self.verify("--reuse-fast", ok=False)["fast"], "FAIL")

    def test_bad_or_expired_receipt_and_failed_or_mutating_run(self):
        self.verify("--reuse-fast")
        self.receipt.write_bytes(b"1:" + self.receipt.read_bytes().split(b":")[1])
        self.assertEqual(self.verify("--reuse-fast")["fast"], "PASS")
        self.receipt.write_bytes(b"\xff")
        fail = self.trace.parent / "fail"
        fail.touch()
        self.assertEqual(self.verify("--reuse-fast", ok=False)["fast"], "FAIL")
        self.assertFalse(self.receipt.exists())
        fail.unlink()
        (self.trace.parent / "change").touch()
        self.assertEqual(self.verify("--reuse-fast")["fast"], "PASS")
        self.assertFalse(self.receipt.exists())

    def test_reject_nonlocal_or_other_scopes(self):
        for option in ("--doctor", "--crate=xray-bin", "--profile=ci", "--profile=full",
                       "--profile=perf", "--profile=release", "--profile=release-preflight",
                       "--tag=v1"):
            self.verify("--reuse-fast", option, ok=False)
        self.verify("--reuse-fast", CI="true", ok=False)
        self.assertFalse(self.trace.exists())

    def test_relative_xray_bin_is_exported_absolute(self):
        result = subprocess.run(
            ["sh", "-c", '. scripts/test-groups.sh\nprintf "%s" "$XRAY_BIN"'],
            cwd=self.root,
            env={**self.env, "XRAY_BIN": "core/bin/xray"},
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, str(self.root / "core/bin/xray"))
        env = {k: v for k, v in self.env.items() if k != "XRAY_BIN"}
        result = subprocess.run(
            ["sh", "-c", '. scripts/test-groups.sh\nprintf "%s" "$XRAY_BIN"'],
            cwd=self.root,
            env=env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, str(self.root / "xray-core-bin/xray"))

    def test_unknown_crate_stops_before_fast(self):
        report = self.verify("--crate=xray-realty", ok=False)
        self.assertEqual(report["error_code"], "UNKNOWN_CRATE")
        self.assertIn("xray-reality", report["detail"])
        self.assertEqual(report["fast"], "NOT-RUN")
        self.assertFalse(self.trace.exists())

    def test_nextest_summary_preserves_status_and_unknown_counts(self):
        report = self.verify("--crate=xray-reality", SUMMARY="unrecognized")
        self.assertIsNone(report["tests"])
        report = self.verify("--crate=xray-reality", SUMMARY="3 tests run: 2 passed, 1 failed, 0 skipped",
                             CARGO_FAIL_MATCH="nextest run", ok=False)
        self.assertEqual(report["error_code"], "TESTS_FAILED")
        self.assertEqual(report["tests"], {"passed": 2, "failed": 1, "skipped": 0})

    def test_fuzz_harness_is_checked_by_fast_and_reports_its_own_failure(self):
        self.verify()
        self.assertIn("check --locked --manifest-path fuzz/Cargo.toml --bins", self.trace.read_text())
        for option in ([], ["--crate=xray-reality"]):
            with self.subTest(option=option):
                report = self.verify(*option, CARGO_FAIL_MATCH="--manifest-path fuzz/Cargo.toml", ok=False)
                self.assertEqual(report["fast"], "FAIL")
                self.assertEqual(report["failed_step"], "fuzz_harness")
                self.assertEqual(report["error_code"], "FUZZ_HARNESS_FAILED")

    def test_crate_fast_keeps_workspace_exclusions_and_bin_manifest(self):
        report = self.verify("--crate=xray-reality")
        self.assertEqual(report["scope"], "crate")
        self.assertEqual(report["crate"], "xray-reality")
        self.assertEqual(report["schema_version"], 1)
        self.assertGreaterEqual(report["duration_ms"], 0)
        self.assertEqual(report["tests"], {"passed": 2, "failed": 0, "skipped": 1})
        trace = self.trace.read_text()
        self.assertIn("-p xray-reality -E not test(test_xray_rs_client)", trace)
        self.assertNotIn("--workspace", trace)
        self.assertNotIn("-p xray-bin", trace)

        self.trace.write_text("")
        self.verify("--crate=xray-bin")
        trace = self.trace.read_text()
        self.assertIn(
            "-p xray-bin --bin xun --test branding --test generation "
            "--test inspection --test cli_management --test status --test doctor --test udp_datagram",
            trace,
        )
        self.assertIn("-p xray-bin --test stress_soak", trace)
        self.assertNotIn("--workspace", trace)
        self.assertNotIn("mux_interop", trace)
        self.assertNotIn("xudp_interop", trace)

    def test_ci_profile_runs_extended_gate_fresh_only(self):
        self.verify("--reuse-fast")
        before = self.trace.read_text()
        report = self.verify("--profile=ci")
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["fast"], "PASS")
        self.assertEqual(report["ci"], "PASS")
        self.assertNotEqual(report["fast"], "REUSED")
        trace = self.trace.read_text()
        self.assertTrue(trace.startswith(before))
        after = trace[len(before):]
        self.assertEqual(after.count("--test stress_soak"), 1)
        self.assertNotIn("binary(=stress_soak)", trace)
        self.assertIn("--test shutdown_signals --test xhttp_shutdown", trace)
        self.assertIn("binary(=shutdown_signals) or binary(=xhttp_shutdown)", trace)
        self.assertEqual(
            self.script_trace.read_text().splitlines(),
            [
                "test-verify-local.py", "test-verify-matrix.py", "test-results-mapping.py",
                "test-tproxy-steering.sh",
                "test-pre-push.sh", "test-release.sh", "test-release-candidate.py",
            ],
        )
        self.assertIn("compose -f compose.yaml config --quiet", self.docker_trace.read_text())
        self.verify("--profile=ci", "--reuse-fast", ok=False)
        self.assertEqual(self.trace.read_text(), trace)

    def test_ci_failures_are_structured(self):
        cases = (
            (
                {"STUB_FAIL": "test-verify-matrix.py"},
                "script_tests", "SCRIPT_TESTS_FAILED",
            ),
            (
                {"CARGO_FAIL_MATCH": "--test shutdown_signals"},
                "standalone", "STANDALONE_FAILED",
            ),
            (
                {"DOCKER_RC": "1"},
                "compose_config", "COMPOSE_CONFIG_FAILED",
            ),
        )
        for extra, step, code in cases:
            with self.subTest(step=step):
                result = subprocess.run(
                    ["scripts/verify.sh", "--profile=ci", "--json"],
                    cwd=self.root, env={**self.env, **extra}, text=True, capture_output=True,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(len(result.stdout.strip().splitlines()), 1)
                report = json.loads(result.stdout)
                self.assertEqual(report["status"], "FAIL")
                self.assertEqual(report["fast"], "PASS")
                self.assertEqual(report["ci"], "FAIL")
                self.assertEqual(report["failed_layer"], "ci")
                self.assertEqual(report["failed_step"], step)
                self.assertEqual(report["error_code"], code)

    def test_ci_requires_linux_and_fails_without_docker(self):
        darwin_bin = self.base / "darwin-bin"
        darwin_bin.mkdir()
        uname = darwin_bin / "uname"
        uname.write_text("#!/bin/sh\necho Darwin\n")
        uname.chmod(0o755)
        result = subprocess.run(
            ["scripts/verify.sh", "--profile=ci", "--json"],
            cwd=self.root,
            env={**self.env, "PATH": f"{darwin_bin}:{self.env['PATH']}"},
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["fast"], "NOT-RUN")
        self.assertEqual(report["ci"], "FAIL")
        self.assertEqual(report["failed_layer"], "ci")
        self.assertEqual(report["failed_step"], "platform")
        self.assertEqual(report["error_code"], "CI_REQUIRES_LINUX")
        self.assertFalse(self.trace.exists())

        narrow = self.base / "narrow-bin"
        narrow.mkdir()
        for name in ("sh", "dirname", "git", "uname", "python3", "basename"):
            target = shutil.which(name)
            if target:
                (narrow / name).symlink_to(target)
        for name in ("cargo", "cc", "rustc", "rustdoc"):
            (narrow / name).symlink_to(self.base / name)
        result = subprocess.run(
            ["scripts/verify.sh", "--profile=ci", "--json"],
            cwd=self.root,
            env={**self.env, "PATH": str(narrow)},
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["failed_layer"], "ci")
        self.assertEqual(report["failed_step"], "compose_version")
        self.assertEqual(report["error_code"], "COMPOSE_UNAVAILABLE")
        self.assertEqual(report["fast"], "NOT-RUN")
        self.assertFalse(self.trace.exists())

    def test_fast_keeps_relay_lib_and_linux_stress_soak_non_ignored_only(self):
        self.clear_traces()
        report = self.verify()
        self.assertEqual(report["fast"], "PASS")
        self.assertEqual(report["scope"], "workspace")
        self.assertIsNone(report["crate"])
        self.assertEqual(report["tests"], {"passed": 6, "failed": 0, "skipped": 3})
        trace = self.trace.read_text()
        self.assertIn(
            "nextest run --locked --no-fail-fast --workspace --exclude xray-bin -E not test(test_xray_rs_client)",
            trace,
        )
        self.assertIn("-p xray-bin --test stress_soak", trace)
        self.assertNotIn("test(=soak_long_run)", trace)
        self.assertFalse(self.soak_trace.exists())

    def test_local_soak_profiles_force_their_durations(self):
        cases = (
            ("soak", "75"),
            ("soak-release", "330"),
        )
        for profile, expected in cases:
            with self.subTest(profile=profile):
                self.clear_traces()
                report = self.verify(f"--profile={profile}", SOAK_SECS="1")
                self.assertEqual(report["status"], "PASS")
                self.assertEqual(report[profile], "PASS")
                self.assertEqual(report["fast"], "NOT-RUN")
                self.assertEqual(self.soak_secs(), [expected])
                trace = self.trace.read_text()
                self.assertIn(
                    "nextest run --locked --release -p xray-bin --test stress_soak "
                    "-E test(=soak_long_run) --run-ignored only --no-capture --no-tests=fail",
                    trace,
                )
                self.assertNotIn("fmt --all", trace)
                self.assertNotIn("build --locked --release -p xray-bin", trace)
                self.assertFalse(self.receipt.exists())

    def test_soak_release_standalone_runs_dirty_without_tag_or_receipt(self):
        (self.root / "dirty-local.txt").write_text("dirty\n")
        self.clear_traces()
        report = self.verify("--profile=soak-release", SOAK_SECS="1")
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["soak-release"], "PASS")
        self.assertEqual(report["fast"], "NOT-RUN")
        self.assertEqual(report["perf"], "NOT-RUN")
        self.assertEqual(report["interop"], "NOT-RUN")
        self.assertEqual(report["release_preflight"], "NOT-RUN")
        self.assertEqual(self.soak_secs(), ["330"])
        trace = self.trace.read_text()
        self.assertNotIn("xray_rs_client", trace)
        self.assertNotIn("build --locked --release -p xray-bin", trace)
        receipt_dir = self.root / ".git/xun-release-receipts"
        self.assertFalse(receipt_dir.exists())

    def test_quick_profile_runs_virtual_idle_and_soak_invariants_only(self):
        self.clear_traces()
        report = self.verify("--profile=quick", SOAK_SECS="1")
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["quick"], "PASS")
        self.assertEqual(report["fast"], "NOT-RUN")
        trace = self.trace.read_text().splitlines()
        self.assertEqual(len(trace), 2)
        self.assertIn(
            "nextest run --locked -p xray-transport --lib -E test(soak_idle_)",
            trace[0],
        )
        self.assertIn("nextest run --locked -p xray-bin --test stress_soak", trace[1])
        self.assertNotIn("--run-ignored", "\n".join(trace))
        self.assertNotIn("test(=soak_long_run)", "\n".join(trace))
        self.assertFalse(self.soak_trace.exists())
        self.assertFalse(self.receipt.exists())

    def test_perf_profile_soak_is_75_seconds(self):
        self.clear_traces()
        report = self.verify("--profile=perf", SOAK_SECS="1")
        self.assertEqual(report["status"], "PASS")
        self.assertIn(report["perf"], ("PASS", "SKIP"))
        self.assertEqual(self.soak_secs(), ["75"])
        self.assertIn("test(=soak_long_run)", self.trace.read_text())

    def test_local_profiles_propagate_work_failures(self):
        cases = (
            ("quick", "test(soak_idle_)", "QUICK_FAILED"),
            ("quick", "--test stress_soak", "QUICK_FAILED"),
            ("soak", "test(=soak_long_run)", "SOAK_FAILED"),
            ("soak-release", "test(=soak_long_run)", "SOAK_RELEASE_FAILED"),
        )
        for profile, match, code in cases:
            with self.subTest(profile=profile, match=match):
                self.clear_traces()
                result = subprocess.run(
                    ["scripts/verify.sh", f"--profile={profile}", "--json"],
                    cwd=self.root,
                    env={**self.env, "CARGO_FAIL_MATCH": match, "SOAK_SECS": "1"},
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                lines = result.stdout.strip().splitlines()
                self.assertEqual(len(lines), 1)
                report = json.loads(lines[0])
                self.assertEqual(report["status"], "FAIL")
                self.assertEqual(report[profile], "FAIL")
                self.assertEqual(report["fast"], "NOT-RUN")
                self.assertEqual(report["failed_layer"], profile)
                self.assertEqual(report["failed_step"], profile)
                self.assertEqual(report["error_code"], code)
                self.assertFalse(self.receipt.exists())

    def test_local_profiles_require_linux(self):
        darwin_bin = self.base / "darwin-local-bin"
        darwin_bin.mkdir()
        uname = darwin_bin / "uname"
        uname.write_text("#!/bin/sh\necho Darwin\n")
        uname.chmod(0o755)
        cases = (
            ("quick", "QUICK_REQUIRES_LINUX"),
            ("soak", "SOAK_REQUIRES_LINUX"),
            ("soak-release", "SOAK_RELEASE_REQUIRES_LINUX"),
        )
        for profile, code in cases:
            with self.subTest(profile=profile):
                self.clear_traces()
                result = subprocess.run(
                    ["scripts/verify.sh", f"--profile={profile}", "--json"],
                    cwd=self.root,
                    env={**self.env, "PATH": f"{darwin_bin}:{self.env['PATH']}"},
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                lines = result.stdout.strip().splitlines()
                self.assertEqual(len(lines), 1)
                report = json.loads(lines[0])
                self.assertEqual(report["status"], "FAIL")
                self.assertEqual(report[profile], "FAIL")
                self.assertEqual(report["fast"], "NOT-RUN")
                self.assertEqual(report["failed_layer"], profile)
                self.assertEqual(report["failed_step"], "platform")
                self.assertEqual(report["error_code"], code)
                self.assertFalse(self.trace.exists())
                self.assertFalse(self.soak_trace.exists())

    def test_local_profiles_reject_incompatible_options(self):
        for profile in ("quick", "soak", "soak-release"):
            report = self.verify("--doctor", f"--profile={profile}")
            self.assertEqual(report["target_profile"], profile)
            self.assertFalse(self.soak_trace.exists())
            for option in (
                "--tag=v1.2.3",
                "--crate=xray-bin",
                "--results=target/results.json",
                "--assets-dir=/tmp/assets",
                "--reuse-fast",
            ):
                with self.subTest(profile=profile, option=option):
                    self.clear_traces()
                    result = subprocess.run(
                        ["scripts/verify.sh", f"--profile={profile}", option, "--json"],
                        cwd=self.root,
                        env=self.env,
                        text=True,
                        capture_output=True,
                    )
                    self.assertEqual(result.returncode, 1, result.stderr)
                    report = json.loads(result.stdout.strip())
                    self.assertEqual(report["status"], "FAIL")
                    self.assertEqual(report[profile], "NOT-RUN")
                    self.assertFalse(self.trace.exists())
                    self.assertFalse(self.soak_trace.exists())

    def test_hyphenated_profile_validated_and_help_list_updated(self):
        self.clear_traces()
        result = subprocess.run(
            ["scripts/verify.sh", "--profile=soak_release", "--json"],
            cwd=self.root,
            env=self.env,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout.strip())
        self.assertEqual(report["error_code"], "INVALID_PROFILE")
        removed = subprocess.run(
            ["scripts/verify.sh", "--profile=extended", "--json"],
            cwd=self.root,
            env=self.env,
            text=True,
            capture_output=True,
        )
        self.assertNotEqual(removed.returncode, 0, removed.stderr)
        self.assertEqual(json.loads(removed.stdout.strip())["error_code"], "INVALID_PROFILE")
        for option in ("--help", "--list"):
            with self.subTest(option=option):
                output = subprocess.run(
                    ["scripts/verify.sh", option],
                    cwd=self.root,
                    env=self.env,
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(output.returncode, 0, output.stderr)
                text = output.stdout + output.stderr
                for profile in ("quick", "soak", "soak-release"):
                    self.assertIn(profile, text)
                self.assertNotIn("--profile=extended", text)
                self.assertNotIn("1800 s", text)
                self.assertIn("330 s", text)
                self.assertNotIn("900 s", text)


class ReleaseVerification(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "repo"
        self.root.mkdir()
        source = Path(__file__).resolve().parent
        scripts = self.root / "scripts"
        scripts.mkdir()
        for name in (
            "verify.sh", "test-groups.sh", "verify-pinned.py", "verify-results.py",
            "verify-local.py", "check-interop.sh", "release-preflight.sh",
            "release-receipt.sh",
        ):
            shutil.copy(source / name, scripts)
        (scripts / "check-hygiene.py").write_text("")
        (self.root / "docs").mkdir()
        (self.root / "docs/06-compatibility.md").write_text(
            "# 兼容性测试方案\n\n### 2.1 依赖版本\n\n```yaml\n"
            "xray-core: v1.2.3（pinned 互通二进制）\n```\n",
            encoding="utf-8",
        )
        (self.root / ".gitignore").write_text("target/\n")
        (self.root / "tracked.txt").write_text("tracked\n")
        self.core_dir = self.base / "core"
        self.core_dir.mkdir()
        core = self.core_dir / "xray"
        core.write_text('#!/bin/sh\necho "Xray 1.2.3"\n')
        core.chmod(0o755)
        (self.core_dir / "VERSION.txt").write_text("Xray-core v1.2.3\n")
        self.env = dict(
            PATH=f"{self.base}:{os.environ['PATH']}",
            HOME=str(self.base),
            GIT_CONFIG_NOSYSTEM="1",
            XRAY_CORE_BIN=str(core),
        )
        self.trace = self.base / "trace"
        self.soak_trace = self.base / "soak-trace"
        cargo = self.base / "cargo"
        cargo.write_text("""#!/bin/sh
echo "$*" >> "$HOME/trace"
case "$*" in
  *"test(=soak_long_run)"*) printf '%s\\n' "${SOAK_SECS:-}" >> "$HOME/soak-trace" ;;
esac
if [ -n "${MUTATE_MATCH:-}" ]; then
  case "$*" in
    *"$MUTATE_MATCH"*) sh -c "$MUTATE_CMD" ;;
  esac
fi
case "$*" in
  metadata*)
    [ -z "${PREFLIGHT_FAIL:-}" ] || exit 1
    printf '{"packages":[{"name":"xray-bin","version":"%s"}]}\\n' "${PKG_VERSION:-1.2.3}"
    exit 0
    ;;
esac
if [ -n "${CARGO_FAIL_MATCH:-}" ]; then
  case "$*" in
    *"$CARGO_FAIL_MATCH"*) exit 1 ;;
  esac
fi
case "$*" in
  *"test(=soak_long_run)"*)
    [ -z "${SOAK_FAIL:-}" ] || exit 1
    ;;
esac
case "$*" in
  *"build --locked --release -p xray-bin"*)
    [ -z "${BUILD_FAIL:-}" ] || exit 1
    mkdir -p target/release
    printf '#!/bin/sh\\necho "xun %s"\\n' "${XUN_VERSION:-1.2.3}" > target/release/xun
    chmod +x target/release/xun
    ;;
esac
exit 0
""")
        cargo.chmod(0o755)
        subprocess.run(["git", "init", "-q"], cwd=self.root, env=self.env, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=self.root, env=self.env, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=self.root, env=self.env, check=True)
        subprocess.run(["git", "add", "-A"], cwd=self.root, env=self.env, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "fixture"], cwd=self.root, env=self.env, check=True)
        self.git_dir = self.root / ".git"
        self.receipt = self.git_dir / "xun-release-receipts/v1.2.3.receipt"

    def head(self):
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=self.root, env=self.env, text=True
        ).strip()

    def trace_lines(self):
        if not self.trace.exists():
            return []
        return self.trace.read_text().splitlines()

    def soak_secs(self):
        if not self.soak_trace.exists():
            return []
        return self.soak_trace.read_text().splitlines()

    def reset_trace(self):
        for path in (self.trace, self.soak_trace):
            if path.exists():
                path.unlink()
        if self.receipt.exists():
            self.receipt.unlink()

    def verify_release(self, ok=True, env=None):
        merged = dict(self.env)
        if env:
            merged.update(env)
        result = subprocess.run(
            ["scripts/verify.sh", "--profile=release", "--tag=v1.2.3", "--json"],
            cwd=self.root, env=merged, text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
        lines = result.stdout.strip().splitlines()
        self.assertEqual(len(lines), 1)
        return json.loads(lines[0])

    def assert_receipt(self, head):
        self.assertTrue(self.receipt.is_file())
        lines = self.receipt.read_text().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0], f"HEAD={head}")
        self.assertEqual(lines[1], "TAG=v1.2.3")
        self.assertRegex(lines[2], r"^COMPLETED=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        subprocess.run(
            ["sh", "scripts/release-receipt.sh", "verify", str(self.receipt), head, "v1.2.3"],
            cwd=self.root, env=self.env, check=True,
        )

    def test_release_success_verifies_all_layers_and_writes_receipt(self):
        head = self.head()
        report = self.verify_release(env={"SOAK_SECS": "1"})
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["fast"], "PASS")
        self.assertEqual(report["interop"], "PASS")
        self.assertEqual(report["perf"], "PASS")
        self.assertEqual(report["release_preflight"], "PASS")
        self.assert_receipt(head)
        self.assertEqual(self.soak_secs(), ["330"])
        trace = self.trace_lines()
        soak_index = next(
            index for index, line in enumerate(trace)
            if "test(=soak_long_run)" in line and "--release" in line
        )
        build_index = next(
            index for index, line in enumerate(trace)
            if "build --locked --release -p xray-bin" in line
        )
        self.assertLess(soak_index, build_index)
        self.assertIn(
            "-E test(=soak_long_run) --run-ignored only --no-capture --no-tests=fail",
            trace[soak_index],
        )

    def test_release_interop_failure_skips_soak_and_build(self):
        report = self.verify_release(
            ok=False, env={"CARGO_FAIL_MATCH": "--test xray_rs_client_test"}
        )
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["fast"], "PASS")
        self.assertEqual(report["interop"], "FAIL")
        self.assertEqual(report["perf"], "NOT-RUN")
        self.assertEqual(report["release_preflight"], "NOT-RUN")
        self.assertEqual(report["failed_layer"], "interop")
        self.assertEqual(report["failed_step"], "check_interop")
        self.assertEqual(report["error_code"], "INTEROP_FAILED")
        self.assertEqual(report["detail"], "interop layer failed")
        self.assertFalse(self.receipt.exists())
        trace = self.trace_lines()
        self.assertFalse(any("test(=soak_long_run)" in line for line in trace))
        self.assertFalse(any("build --locked --release -p xray-bin" in line for line in trace))

    def test_release_soak_failure_skips_build(self):
        report = self.verify_release(ok=False, env={"SOAK_FAIL": "1"})
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["fast"], "PASS")
        self.assertEqual(report["interop"], "PASS")
        self.assertEqual(report["perf"], "FAIL")
        self.assertEqual(report["release_preflight"], "NOT-RUN")
        self.assertEqual(report["failed_layer"], "perf")
        self.assertEqual(report["failed_step"], "soak")
        self.assertEqual(report["error_code"], "SOAK_FAILED")
        self.assertEqual(report["detail"], "330 s soak failed")
        self.assertFalse(self.receipt.exists())
        trace = self.trace_lines()
        self.assertTrue(any("test(=soak_long_run)" in line for line in trace))
        self.assertFalse(any("build --locked --release -p xray-bin" in line for line in trace))

    def test_release_other_layer_failures_never_sign(self):
        cases = (
            (
                {"CARGO_FAIL_MATCH": "fmt --all"},
                "fast", "fmt", "FMT_FAILED",
                {"fast": "FAIL", "interop": "NOT-RUN", "perf": "NOT-RUN",
                 "release_preflight": "NOT-RUN"},
                ("soak", "build"),
            ),
            (
                {"PREFLIGHT_FAIL": "1"},
                "release", "release_preflight", "PREFLIGHT_FAILED",
                {"fast": "PASS", "interop": "PASS", "perf": "PASS",
                 "release_preflight": "FAIL"},
                ("build",),
            ),
            (
                {"BUILD_FAIL": "1"},
                "release", "release_build", "RELEASE_BUILD_FAILED",
                {"fast": "PASS", "interop": "PASS", "perf": "PASS",
                 "release_preflight": "FAIL"},
                (),
            ),
            (
                {"XUN_VERSION": "1.2.4"},
                "release", "release_version", "VERSION_MISMATCH",
                {"fast": "PASS", "interop": "PASS", "perf": "PASS",
                 "release_preflight": "FAIL"},
                (),
            ),
        )
        for env, layer, step, code, statuses, trace_markers in cases:
            with self.subTest(layer=step):
                self.reset_trace()
                report = self.verify_release(ok=False, env=env)
                self.assertEqual(report["status"], "FAIL")
                for key, value in statuses.items():
                    self.assertEqual(report[key], value)
                self.assertEqual(report["failed_layer"], layer)
                self.assertEqual(report["failed_step"], step)
                self.assertEqual(report["error_code"], code)
                self.assertFalse(self.receipt.exists())
                trace = "\n".join(self.trace_lines())
                if "soak" in trace_markers:
                    self.assertNotIn("test(=soak_long_run)", trace)
                if "build" in trace_markers:
                    self.assertNotIn("build --locked --release -p xray-bin", trace)

    def test_release_missing_pinned_asset_fails_before_gates(self):
        report = self.verify_release(
            ok=False, env={"XRAY_CORE_BIN": str(self.base / "missing-xray")}
        )
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["fast"], "NOT-RUN")
        self.assertEqual(report["interop"], "FAIL")
        self.assertEqual(report["perf"], "NOT-RUN")
        self.assertEqual(report["release_preflight"], "NOT-RUN")
        self.assertEqual(report["failed_layer"], "interop")
        self.assertEqual(report["failed_step"], "asset_check")
        self.assertEqual(report["error_code"], "MISSING_ASSET")
        self.assertFalse(self.receipt.exists())
        self.assertEqual(self.trace_lines(), [])

    def test_release_receipt_rejected_when_head_changes_during_run(self):
        head = self.head()
        report = self.verify_release(
            ok=False,
            env={
                "MUTATE_MATCH": "build --locked --release -p xray-bin",
                "MUTATE_CMD": "git commit --allow-empty -q -m shifted",
            },
        )
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["fast"], "PASS")
        self.assertEqual(report["interop"], "PASS")
        self.assertEqual(report["perf"], "PASS")
        self.assertEqual(report["release_preflight"], "FAIL")
        self.assertEqual(report["failed_layer"], "release")
        self.assertEqual(report["failed_step"], "receipt")
        self.assertEqual(report["error_code"], "RELEASE_RECEIPT_FAILED")
        self.assertFalse(self.receipt.exists())
        self.assertNotEqual(self.head(), head)
        self.assertEqual(
            subprocess.check_output(
                ["git", "status", "--porcelain", "--untracked-files=normal"],
                cwd=self.root, env=self.env, text=True,
            ),
            "",
        )

    def test_release_receipt_rejected_for_dirty_start(self):
        (self.root / "untracked.txt").write_text("dirty at start\n")
        report = self.verify_release(ok=False)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["failed_layer"], "release")
        self.assertEqual(report["failed_step"], "workspace")
        self.assertEqual(report["error_code"], "RELEASE_WORKSPACE_INVALID")
        self.assertFalse(self.receipt.exists())
        self.assertEqual(self.trace_lines(), [])

    def test_release_receipt_rejected_for_dirty_tree_during_run(self):
        report = self.verify_release(
            ok=False,
            env={
                "MUTATE_MATCH": "build --locked --release -p xray-bin",
                "MUTATE_CMD": "printf 'dirty\\n' >> tracked.txt",
            },
        )
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["failed_layer"], "release")
        self.assertEqual(report["failed_step"], "receipt")
        self.assertEqual(report["error_code"], "RELEASE_RECEIPT_FAILED")
        self.assertFalse(self.receipt.exists())
        self.assertNotEqual(
            subprocess.check_output(
                ["git", "status", "--porcelain", "--untracked-files=normal"],
                cwd=self.root, env=self.env, text=True,
            ),
            "",
        )

    def test_release_receipt_works_with_hook_git_dir(self):
        head = self.head()
        for git_dir in (".git", str(self.git_dir)):
            with self.subTest(git_dir=git_dir):
                self.reset_trace()
                report = self.verify_release(
                    env={"GIT_DIR": git_dir, "GIT_PREFIX": ""}
                )
                self.assertEqual(report["status"], "PASS")
                self.assertEqual(report["release_preflight"], "PASS")
                self.assert_receipt(head)


if __name__ == "__main__":
    unittest.main()
