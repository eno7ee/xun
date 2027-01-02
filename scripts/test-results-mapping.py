#!/usr/bin/env python3
"""Exercise verify-matrix.py results mapping without running cargo."""

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent


def load_matrix_module():
    path = Path(__file__).resolve().parent / "verify-matrix.py"
    spec = importlib.util.spec_from_file_location("verify_matrix", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VM = load_matrix_module()
REAL = VM.load_results_module()


class FakeResultsModule:
    STATUS_VALUES = REAL.STATUS_VALUES
    norm_path = staticmethod(REAL.norm_path)
    normalize_pinned = staticmethod(REAL.normalize_pinned)

    def __init__(
        self,
        loaded,
        platform="linux-x86_64",
        head="head",
        digest="digest",
        sha="sha",
        local_pinned=None,
    ):
        self.loaded = loaded
        self.platform = platform
        self.head = head
        self.digest = digest
        self.sha = sha
        self.local_pinned = local_pinned

    def platform_id(self):
        return self.platform

    def git_head(self, root):
        return self.head

    def worktree_digest(self, root, exclude=()):
        return self.digest

    def load_results(self, path):
        return copy.deepcopy(self.loaded)

    def core_sha256(self, binary):
        return self.sha

    def pinned_version(self, root, xray_core_bin):
        if self.local_pinned is not None:
            return self.local_pinned
        return self.loaded.get("pinned", "unknown")


def test_entry(path, name, status="PASS"):
    return {
        "id": f"{path}::{name}",
        "name": name,
        "path": path,
        "binary_id": "xray-bin::fixture",
        "package": "xray-bin",
        "status": status,
    }


class MappingTests(unittest.TestCase):
    def setUp(self):
        self.report = VM.parse_matrix(VM.DOC.read_text(encoding="utf-8"))

    def test_document_rows_have_precise_expected_ids(self):
        module = FakeResultsModule({"tests": []})
        covered = [
            item
            for group in self.report["groups"]
            for item in group["items"]
            if item["coverage"] != "uncovered"
        ]
        self.assertEqual(len(covered), 33)
        expected_by_surface = {}
        for item in covered:
            expected, unknown = VM.expected_from_item(item, module)
            self.assertFalse(unknown, item["surface"])
            self.assertTrue(expected, item["surface"])
            expected_by_surface[item["surface"]] = expected

        reality_names = {
            entry["name"].rsplit("::", 1)[-1]
            for entry in expected_by_surface["REALITY 握手与会话认证（双向）"]
        }
        self.assertIn("xray_core_client_mux_through_xray_rs_server", reality_names)
        self.assertNotIn("xray_rs_client_mux_through_xray_core_server", reality_names)
        self.assertIn("core_client_vision_xudp_udp_through_xray_rs_server", reality_names)
        self.assertIn("core_client_mux_xudp_udp_through_xray_rs_server", reality_names)
        self.assertNotIn(
            "xray_rs_client_vision_xudp_udp_through_xray_core_server",
            reality_names,
        )

        vision_names = {
            entry["name"].rsplit("::", 1)[-1]
            for entry in expected_by_surface["Vision 流控（双向）"]
        }
        self.assertNotIn("core_client_mux_xudp_udp_through_xray_rs_server", vision_names)
        self.assertNotIn("xray_rs_client_udp443_gate_follows_flow_suffix", vision_names)
        self.assertIn("xray_core_client_tcp_vision_through_xray_rs_server", vision_names)
        self.assertIn("xray_rs_vision_xudp_loopback", vision_names)

        mux_names = {
            entry["name"].rsplit("::", 1)[-1]
            for entry in expected_by_surface["mux.cool TCP 流复用（双向）"]
        }
        self.assertIn("xray_core_client_mux_through_xray_rs_server", mux_names)
        self.assertIn("xray_rs_client_mux_through_xray_core_server", mux_names)
        self.assertNotIn("echo_throughput_counts_bits_in_both_directions", mux_names)

        xudp_names = {
            entry["name"].rsplit("::", 1)[-1]
            for entry in expected_by_surface["XUDP（666 独立形态 + 9527 共享隧道，双向）"]
        }
        self.assertIn("core_client_mux_xudp_udp_through_xray_rs_server", xudp_names)
        self.assertNotIn("xray_rs_client_udp443_gate_follows_flow_suffix", xudp_names)

        golden_names = {
            entry["name"] for entry in expected_by_surface["协议字节差分（golden 向量）"]
        }
        self.assertIn("golden_mux_frame_sequence", golden_names)
        self.assertTrue(all(name.startswith("golden_") for name in golden_names))
        geo_names = {
            entry["name"]
            for entry in expected_by_surface["真实资产对照（geo 按 kind 分层采样 rs↔core）"]
        }
        self.assertIn("census_real_geo_assets", geo_names)

        short_id = expected_by_surface["无效 ShortId → 回落"]
        self.assertEqual(
            {entry["id"] for entry in short_id},
            {
                "xray-reality/src/lib.rs::auth::tests::test_validate_short_id",
                "xray-reality/src/lib.rs::auth::tests::test_validate_short_id_edge_entries",
                "xray-bin/tests/reality_compat.rs::unknown_short_id_selects_fallback",
                "xray-reality/src/lib.rs::auth::tests::test_validate_short_id_trailing_zeros_are_significant",
            },
        )
        version = expected_by_surface["minClientVer/maxClientVer 配置链端到端"]
        self.assertEqual(
            {entry["id"] for entry in version},
            {
                "xray-reality/src/lib.rs::auth::tests::test_validate_version_range",
                "xray-bin/tests/reality_routes.rs::client_version_range_routes_outside_bounds_to_fallback",
            },
        )
        outbound = expected_by_surface["REALITY 客户端公钥字段优先级"]
        self.assertEqual(
            outbound[0]["id"],
            "xray-proxy/src/lib.rs::handler::reality::outbound::tests::reality_password_precedes_public_key_when_nonempty",
        )
        freedom = expected_by_surface[
            "freedom 私网/环回黑洞默认（对齐 core，finalRules 覆盖）"
        ]
        self.assertEqual(
            {entry["path"] for entry in freedom},
            {"xray-proxy/src/lib.rs", "xray-bin/tests/proxy_compat.rs"},
        )
        self.assertIn(
            "final_rule::tests::default_block_private_matches_internal_targets",
            {entry["name"] for entry in freedom},
        )

    def test_stable_ids_keep_mapping_when_surface_titles_change(self):
        module = FakeResultsModule({"tests": []})
        for group in self.report["groups"]:
            for item in group["items"]:
                expected, unknown = VM.expected_from_item(item, module)
                renamed = copy.deepcopy(item)
                renamed["surface"] = "renamed natural-language title"
                renamed_expected, renamed_unknown = VM.expected_from_item(renamed, module)
                self.assertEqual(expected, renamed_expected, item.get("id"))
                self.assertEqual(unknown, renamed_unknown, item.get("id"))

    def test_mixed_entrypoints_union_and_wrong_directories_stay_unknown(self):
        module = FakeResultsModule({"tests": []})
        item = {
            "id": "test.mixed",
            "surface": "mixed",
            "entrypoints": [
                "test_validate_timestamp",
                "xray-bin/tests/tls_interop.rs",
                "xray-vless/tests/golden_vectors.rs::golden_request_header_tcp_ipv4",
            ],
        }
        expected, unknown = VM.expected_from_item(item, module)
        self.assertFalse(unknown)
        names = {entry["name"] for entry in expected}
        self.assertEqual(len(expected), 10)
        self.assertIn("auth::tests::test_validate_timestamp", names)
        self.assertIn("golden_request_header_tcp_ipv4", names)
        self.assertIn("xray_rs_client_tcp_tls_through_xray_core_server", names)

        for entrypoints in (
            ["wrong/xhttp_interop.rs"],
            ["wrong/xhttp_interop.rs::xray_core_client_xhttp_plain_through_xray_rs_server"],
            ["wrong/xray-bin/tests/xhttp_interop.rs::xray_core_client_xhttp_plain_through_xray_rs_server"],
            ["lib.rs"],
        ):
            with self.subTest(entrypoints=entrypoints):
                item = {
                    "id": "test.ambiguous",
                    "surface": "ambiguous",
                    "entrypoints": entrypoints,
                }
                expected, unknown = VM.expected_from_item(item, module)
                self.assertTrue(unknown, entrypoints)
                if entrypoints == ["lib.rs"]:
                    self.assertTrue(expected)
                else:
                    self.assertEqual(expected, [])

    def test_duplicate_and_invalid_item_ids_fail_parsing(self):
        text = VM.DOC.read_text(encoding="utf-8")
        duplicate = text.replace("| vless.mlkem |", "| vless.reality |", 1)
        with self.assertRaisesRegex(ValueError, "duplicate item id"):
            VM.parse_matrix(duplicate)
        empty = text.replace("| vless.vision |", "|  |", 1)
        with self.assertRaisesRegex(ValueError, "invalid item id"):
            VM.parse_matrix(empty)

    def test_real_matrix_keeps_33_unique_ids_and_65_expected_tests(self):
        module = FakeResultsModule({"tests": []})
        ids = []
        expected_ids = set()
        for group in self.report["groups"]:
            for item in group["items"]:
                ids.append(item["id"])
                expected, unknown = VM.expected_from_item(item, module)
                self.assertFalse(unknown, item["id"])
                expected_ids.update(entry["id"] for entry in expected)
        self.assertEqual(len(ids), 33)
        self.assertEqual(len(set(ids)), 33)
        self.assertEqual(len(expected_ids), 86)

    def test_document_pinned_matches_local_version_file(self):
        version_file = ROOT / "xray-core-bin" / "VERSION.txt"
        if not version_file.exists():
            self.skipTest("local pinned VERSION.txt absent")
        first = version_file.read_text(encoding="utf-8").splitlines()[0]
        match = re.search(r"v([0-9][0-9A-Za-z.+-]*)", first)
        self.assertIsNotNone(match)
        self.assertEqual(
            REAL.normalize_pinned(self.report["pinned"]),
            match.group(1),
        )


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.results = Path(self.temp.name) / "results.json"

    def base_report(self):
        return VM.parse_matrix(VM.DOC.read_text(encoding="utf-8"))

    def items(self, report):
        return {
            item["surface"]: item
            for group in report["groups"]
            for item in group["items"]
        }

    def run_reconcile(self, report, loaded, **module_kwargs):
        module = FakeResultsModule(loaded, **module_kwargs)
        with mock.patch.object(VM, "load_results_module", return_value=module):
            return VM.reconcile(report, self.results, ROOT)

    def loaded(self, tests, pinned=None, gate_status="PASS", core_sha256="sha", **extra):
        report = self.base_report()
        if pinned is None:
            pinned = report["pinned"]
        data = {
            "schema_version": 1,
            "kind": "xun-verify-results",
            "profile": "full",
            "platform": "linux-x86_64",
            "git_head": "head",
            "worktree_digest": "digest",
            "pinned": pinned,
            "gate_status": gate_status,
            "core_sha256": core_sha256,
            "tests": tests,
        }
        data.update(extra)
        return data

    def expected_map(self):
        module = FakeResultsModule({"tests": []})
        return {
            item["surface"]: VM.expected_from_item(item, module)[0]
            for group in VM.parse_matrix(VM.DOC.read_text(encoding="utf-8"))["groups"]
            for item in group["items"]
        }

    def test_partial_row_never_passes_and_fail_beats_missing(self):
        report = self.base_report()
        surface = "XHTTP（双向 + packet-up/downloadSettings 变体）"
        self.items(report)[surface].update(coverage="partial", partial=True)
        partial_report = copy.deepcopy(report)
        expected = self.expected_map()[surface]
        tests = [
            test_entry(entry["path"], entry["name"], "PASS")
            for entry in expected
        ]
        reconciled = self.run_reconcile(report, self.loaded(tests))
        item = self.items(reconciled)[surface]
        self.assertTrue(item["partial"])
        self.assertNotEqual(item["status"], "PASS")
        self.assertEqual(item["status"], "NOT-RUN")
        self.assertEqual(item["result"]["passed"], 9)
        self.assertEqual(item["result"]["expected"], 9)
        self.assertEqual(item["result"]["matched"], 9)
        self.assertNotIn("tests", item["result"])
        self.assertNotIn("status", item["result"])
        self.assertNotIn("execution_status", item)
        self.assertNotIn("passed", item)
        self.assertNotIn("complete", item)

        report = partial_report
        failing = copy.deepcopy(tests)
        for entry in failing:
            if entry["path"] == "xray-bin/tests/xhttp_interop.rs":
                entry["status"] = "FAIL"
                break
        only_failing = [
            entry for entry in failing
            if entry["name"] == next(
                expect["name"] for expect in expected
                if expect["path"] == "xray-bin/tests/xhttp_interop.rs"
            )
        ]
        reconciled = self.run_reconcile(report, self.loaded(only_failing))
        item = self.items(reconciled)[surface]
        self.assertEqual(item["status"], "FAIL")
        self.assertEqual(item["result"]["failed"], 1)
        self.assertGreater(len(item["result"]["missing"]), 0)
        self.assertTrue(item["result"]["partial"])
        self.assertEqual(reconciled["status"], "FAIL")

    def test_unknown_entry_is_conservative_not_run(self):
        report = self.base_report()
        reconciled = self.run_reconcile(report, self.loaded([]))
        item = self.items(reconciled)["回落目标 dest/target 双名接受"]
        self.assertNotEqual(item["status"], "PASS")
        self.assertEqual(item["status"], "NOT-RUN")

        custom = {
            "schema_version": 1,
            "matrix": "compatibility",
            "surface": "x",
            "pinned": "v1.2.3",
            "groups": [{
                "id": "4.1",
                "title": "t",
                "items": [{
                    "surface": "unknown",
                    "cases": [],
                    "entry": "`missing.rs`",
                    "entrypoints": ["missing.rs"],
                    "coverage": "entrypoint",
                    "partial": False,
                    "uncovered": False,
                }],
            }],
        }
        loaded = self.loaded([])
        loaded["pinned"] = "v1.2.3"
        reconciled = self.run_reconcile(custom, loaded)
        item = reconciled["groups"][0]["items"][0]
        self.assertTrue(item["result"]["unknown_file"])
        self.assertEqual(item["status"], "NOT-RUN")

    def test_geo_ignored_results_report_skip(self):
        report = self.base_report()
        surface = "真实资产对照（geo 按 kind 分层采样 rs↔core）"
        expected = self.expected_map()[surface]
        tests = [
            test_entry(entry["path"], entry["name"], "SKIP")
            for entry in expected
        ]
        reconciled = self.run_reconcile(report, self.loaded(tests))
        item = self.items(reconciled)[surface]
        self.assertEqual(item["status"], "SKIP")
        self.assertEqual(item["result"]["skipped"], 4)
        self.assertEqual(item["result"]["passed"], 0)
        self.assertNotIn(item["status"], ("PASS", "FAIL"))

    def test_stale_report_keeps_unobserved_tests_not_run(self):
        report = self.base_report()
        surface = "标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向）"
        expected = self.expected_map()[surface]
        observed = [
            test_entry(entry["path"], entry["name"], "PASS")
            for entry in expected[:4]
        ]
        loaded = self.loaded(observed, platform="other-arch")
        reconciled = self.run_reconcile(report, loaded)
        item = self.items(reconciled)[surface]
        self.assertFalse(reconciled["execution"]["fresh"])
        self.assertEqual(item["status"], "STALE")
        self.assertEqual(item["result"]["matched"], 4)
        self.assertEqual(item["result"]["expected"], 8)
        self.assertEqual(item["result"]["stale"], 4)
        self.assertEqual(item["result"]["not_run"], 4)
        self.assertEqual(len(item["result"]["missing"]), 4)
        missing_ids = set(item["result"]["missing"])
        for entry in item["tests"]:
            if entry["id"] in missing_ids:
                self.assertEqual(entry["status"], "NOT-RUN")
            else:
                self.assertEqual(entry["status"], "STALE")
        self.assertIn("platform", reconciled["execution"]["stale_reasons"])

        report = self.base_report()
        reconciled = self.run_reconcile(
            report, self.loaded([], platform="other-arch")
        )
        item = self.items(reconciled)[surface]
        self.assertEqual(item["status"], "NOT-RUN")
        self.assertTrue(all(entry["status"] == "NOT-RUN" for entry in item["tests"]))

    def test_old_document_without_ids_is_conservative_for_grouped_files(self):
        base = self.base_report()
        custom = {
            "schema_version": 1,
            "matrix": "compatibility",
            "surface": "x",
            "pinned": base["pinned"],
            "groups": [{
                "id": "4.1",
                "title": "legacy",
                "items": [{
                    "surface": "legacy renamed row",
                    "cases": [],
                    "entry": "`transport_interop.rs`",
                    "entrypoints": ["transport_interop.rs"],
                    "coverage": "entrypoint",
                    "partial": False,
                    "uncovered": False,
                }],
            }],
        }
        reconciled = self.run_reconcile(custom, self.loaded([]))
        item = reconciled["groups"][0]["items"][0]
        self.assertTrue(item["result"]["unknown_file"])
        self.assertEqual(item["status"], "NOT-RUN")

    def test_unknown_entrypoint_never_masks_fail(self):
        base = self.base_report()
        item = {
            "id": "vless.vision",
            "surface": "Vision 流控（双向）",
            "cases": [],
            "entry": "`transport_interop.rs`、`missing.rs`",
            "entrypoints": ["transport_interop.rs", "missing.rs"],
            "coverage": "entrypoint",
            "partial": False,
            "uncovered": False,
        }
        custom = {
            "schema_version": 1,
            "matrix": "compatibility",
            "surface": "x",
            "pinned": base["pinned"],
            "groups": [{"id": "4.1", "title": "t", "items": [item]}],
        }
        failing = [
            test_entry(
                "xray-bin/tests/transport_interop.rs",
                "xray_core_client_tcp_vision_through_xray_rs_server",
                "FAIL",
            )
        ]
        reconciled = self.run_reconcile(copy.deepcopy(custom), self.loaded(failing))
        result = reconciled["groups"][0]["items"][0]
        self.assertTrue(result["result"]["unknown_file"])
        self.assertEqual(result["status"], "FAIL")

        passing = copy.deepcopy(failing)
        passing[0]["status"] = "PASS"
        reconciled = self.run_reconcile(copy.deepcopy(custom), self.loaded(passing))
        result = reconciled["groups"][0]["items"][0]
        self.assertTrue(result["result"]["unknown_file"])
        self.assertEqual(result["status"], "NOT-RUN")

    def test_gate_failure(self):
        report = self.base_report()
        surface = "标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向）"
        expected = self.expected_map()[surface]
        tests = [
            test_entry(entry["path"], entry["name"], "PASS")
            for entry in expected
        ]
        loaded = self.loaded(tests, gate_status="FAIL")
        reconciled = self.run_reconcile(report, loaded)
        self.assertEqual(reconciled["gate_status"], "FAIL")
        self.assertEqual(reconciled["execution"]["gate_status"], "FAIL")
        self.assertEqual(reconciled["status"], "FAIL")
        self.assertEqual(reconciled["execution"]["metadata"]["core_sha256"], "sha")

    def test_core_sha_mismatch_and_empty_hash_are_stale(self):
        surface = "标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向）"
        expected = self.expected_map()[surface]
        tests = [
            test_entry(entry["path"], entry["name"], "PASS")
            for entry in expected
        ]
        for recorded, current in (
            ("different", "sha"),
            ("sha", ""),
            ("", "sha"),
            ("", ""),
        ):
            report = self.base_report()
            loaded = self.loaded(tests, core_sha256=recorded)
            reconciled = self.run_reconcile(report, loaded, sha=current)
            self.assertFalse(reconciled["execution"]["fresh"])
            self.assertIn("core_sha256", reconciled["execution"]["stale_reasons"])
            self.assertEqual(
                reconciled["execution"]["results_metadata"]["core_sha256"],
                recorded,
            )

    def test_local_version_file_change_marks_pinned_stale(self):
        report = self.base_report()
        surface = "标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向）"
        expected = self.expected_map()[surface]
        tests = [
            test_entry(entry["path"], entry["name"], "PASS")
            for entry in expected
        ]
        reconciled = self.run_reconcile(
            report,
            self.loaded(tests),
            local_pinned="v0.0.1",
        )
        self.assertFalse(reconciled["execution"]["fresh"])
        self.assertIn("pinned", reconciled["execution"]["stale_reasons"])
        self.assertEqual(
            self.items(reconciled)[surface]["status"],
            "STALE",
        )

    def test_missing_contract_fields_are_not_fabricated(self):
        surface = "标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向）"
        expected = self.expected_map()[surface]
        tests = [
            test_entry(entry["path"], entry["name"], "PASS")
            for entry in expected
        ]
        for field in ("core_sha256", "gate_status"):
            report = self.base_report()
            loaded = self.loaded(tests)
            del loaded[field]
            with self.assertRaises(KeyError):
                self.run_reconcile(report, loaded)

    def test_expected_tests_are_globally_distinct(self):
        report = self.base_report()
        module = FakeResultsModule({"tests": []})
        expected_ids = set()
        row_sum = 0
        for group in report["groups"]:
            for item in group["items"]:
                expected, _ = VM.expected_from_item(item, module)
                expected_ids.update(entry["id"] for entry in expected)
                row_sum += len(expected)
        self.assertGreater(row_sum, len(expected_ids))
        tests = [
            test_entry(
                "xray-bin/tests/xudp_interop.rs",
                "core_client_vision_xudp_udp_through_xray_rs_server",
            ),
            test_entry(
                "xray-bin/tests/xudp_interop.rs",
                "core_client_mux_xudp_udp_through_xray_rs_server",
            ),
        ]
        reconciled = self.run_reconcile(report, self.loaded(tests))
        summary = reconciled["execution"]["summary"]
        self.assertEqual(summary["expected_tests"], len(expected_ids))
        self.assertEqual(summary["matched_tests"], 2)
        self.assertEqual(summary["unmatched_tests"], 0)
        self.assertEqual(summary["passed"], 2)

    def test_unmatched_results_are_counted_not_listed(self):
        report = self.base_report()
        surface = "标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向）"
        expected = self.expected_map()[surface]
        tests = [
            test_entry(entry["path"], entry["name"], "PASS")
            for entry in expected
        ]
        tests.extend(
            test_entry("xray-bin/tests/tls_interop.rs", f"unused_{index}", "PASS")
            for index in range(200)
        )
        reconciled = self.run_reconcile(report, self.loaded(tests))
        execution = reconciled["execution"]
        self.assertEqual(execution["summary"]["matched_tests"], 8)
        self.assertEqual(execution["summary"]["unmatched_tests"], 200)
        self.assertNotIn("unmatched_tests", execution)
        self.assertIsInstance(execution["summary"]["unmatched_tests"], int)
        self.assertEqual(execution["summary"]["passed"], 8)
        self.assertNotIn("unused_0", json.dumps(reconciled))

    def test_fresh_metadata_matches_core_sha(self):
        report = self.base_report()
        surface = "标准 TLS security（tcp/ws/httpupgrade/xhttp ×双向）"
        expected = self.expected_map()[surface]
        tests = [
            test_entry(entry["path"], entry["name"], "PASS")
            for entry in expected
        ]
        reconciled = self.run_reconcile(report, self.loaded(tests))
        item = self.items(reconciled)[surface]
        self.assertTrue(reconciled["execution"]["fresh"])
        self.assertEqual(item["status"], "PASS")
        self.assertEqual(item["result"]["passed"], 8)
        self.assertEqual(item["result"]["failed"], 0)
        self.assertEqual(item["result"]["skipped"], 0)
        self.assertEqual(reconciled["execution"]["summary"]["passed"], 8)


if __name__ == "__main__":
    unittest.main()
