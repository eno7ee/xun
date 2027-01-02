#!/usr/bin/env python3
"""Compatibility matrix view derived from docs/06-compatibility.md."""

import fnmatch
import json
import os
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "docs" / "06-compatibility.md"

HEADING = re.compile(r"^(#{2,6})\s+(\d+(?:\.\d+)*)\b[^\n]*$")
NO_RUN_PHRASES = ("NOT-RUN", "无专用端到端运行用例")
REQUIRED_GROUPS = ("4.1", "4.2", "4.3")


def numbered_section(text, number):
    lines = text.splitlines()
    start = None
    level = None
    for i, line in enumerate(lines):
        match = HEADING.match(line)
        if not match:
            continue
        if start is None:
            if match.group(2) == number:
                start = i + 1
                level = len(match.group(1))
        elif len(match.group(1)) <= level:
            return lines[start:i]
    if start is None:
        raise ValueError(f"missing section {number}")
    return lines[start:]


def parse_pinned(text):
    section = numbered_section(text, "2.1")
    match = re.search(
        r"(?m)^\s*xray-core:\s*(v[0-9][0-9A-Za-z.+-]*)",
        "\n".join(section),
    )
    if match:
        return match.group(1)
    raise ValueError("missing pinned xray-core version")


def split_cells(line):
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def parse_table(lines):
    rows = []
    columns = None
    for line in lines:
        if not line.startswith("|"):
            continue
        cells = split_cells(line)
        if columns is None:
            columns = cells
            continue
        if all(re.fullmatch(r":?-+:?", cell) for cell in cells):
            continue
        if len(cells) != len(columns):
            raise ValueError(f"table column mismatch: {line}")
        rows.append(dict(zip(columns, cells)))
    return rows


def plain(text):
    return text.replace("`", "").replace("**", "").strip()


def parse_cases(text):
    text = text.strip()
    if not text or text in ("—", "-"):
        return []
    return [part.strip() for part in re.split(r"[、,，]", text) if part.strip()]


def split_outside_parens(text):
    parts = []
    depth = 0
    start = 0
    for i, char in enumerate(text):
        if char in "(（":
            depth += 1
        elif char in ")）":
            depth = max(0, depth - 1)
        elif char in ";；" and depth == 0:
            parts.append(text[start:i].strip())
            start = i + 1
    parts.append(text[start:].strip())
    return [part for part in parts if part]


def is_no_run(segment):
    return any(phrase in segment for phrase in NO_RUN_PHRASES)


def classify_entry(entry):
    segments = split_outside_parens(entry)
    marked = [segment for segment in segments if is_no_run(segment)]
    covered = [segment for segment in segments if not is_no_run(segment)]
    if marked and covered:
        coverage = "partial"
    elif marked:
        coverage = "uncovered"
    else:
        coverage = "entrypoint"
    entrypoints = []
    for segment in covered:
        for match in re.finditer(r"`([^`]+)`", segment):
            name = match.group(1).strip()
            if name and name not in entrypoints:
                entrypoints.append(name)
    return coverage, entrypoints


def parse_matrix(text):
    pinned = parse_pinned(text)
    lines = numbered_section(text, "4")
    groups = []
    seen_item_ids = {}
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.startswith("### "):
            match = re.match(r"^###\s+(4\.\d+)\s+(.+?)\s*$", line)
            if not match:
                raise ValueError(f"invalid group heading: {line}")
            group_id, title = match.group(1), match.group(2)
            if any(group["id"] == group_id for group in groups):
                raise ValueError(f"duplicate group {group_id}")
            index += 1
            block = []
            while index < len(lines) and not lines[index].startswith("### "):
                block.append(lines[index])
                index += 1
            rows = parse_table(block)
            if not rows:
                raise ValueError(f"missing table in section {group_id}")
            items = []
            for row in rows:
                if "行为面" not in row or "运行入口" not in row:
                    raise ValueError(f"missing columns in section {group_id}")
                entry = row["运行入口"]
                if not entry:
                    raise ValueError(f"empty entry in section {group_id}")
                coverage, entrypoints = classify_entry(entry)
                if coverage != "uncovered" and not entrypoints:
                    raise ValueError(f"missing test reference in section {group_id}: {entry}")
                item = {
                    "surface": plain(row["行为面"]),
                    "cases": parse_cases(row.get("用例", "")),
                    "entry": entry,
                    "entrypoints": entrypoints,
                    "coverage": coverage,
                    "partial": coverage == "partial",
                    "uncovered": coverage == "uncovered",
                }
                id_key = next((key for key in row if key.lower() == "id"), None)
                if id_key is not None:
                    item_id = plain(row[id_key])
                    if not item_id or any(ch.isspace() for ch in item_id):
                        raise ValueError(f"invalid item id {item_id!r} in section {group_id}")
                    if item_id in seen_item_ids:
                        raise ValueError(
                            f"duplicate item id {item_id!r} in section {group_id} "
                            f"(already used in section {seen_item_ids[item_id]})"
                        )
                    seen_item_ids[item_id] = group_id
                    item["id"] = item_id
                items.append(item)
            groups.append({"id": group_id, "title": plain(title), "items": items})
        else:
            index += 1
    seen = {group["id"] for group in groups}
    missing = [group_id for group_id in REQUIRED_GROUPS if group_id not in seen]
    if missing:
        raise ValueError(f"missing groups: {', '.join(missing)}")
    summary = {
        "groups": len(groups),
        "items": sum(len(group["items"]) for group in groups),
    }
    for coverage in ("entrypoint", "partial", "uncovered"):
        summary[coverage] = sum(
            1
            for group in groups
            for item in group["items"]
            if item["coverage"] == coverage
        )
    return {
        "schema_version": 1,
        "matrix": "compatibility",
        "source": "docs/06-compatibility.md",
        "section": "4",
        "pinned": pinned,
        "execution": "none",
        "note": "static coverage from the section 4 tables; entrypoints are not execution results",
        "groups": groups,
        "summary": summary,
    }


def load_results_module():
    import importlib.util

    path = Path(__file__).resolve().parent / "verify-results.py"
    spec = importlib.util.spec_from_file_location("verify_results", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VISION_TESTS = (
    "xray_core_client_tcp_vision_through_xray_rs_server",
    "xray_rs_client_tcp_vision_through_xray_core_server",
)
WS_HTTPUPGRADE_TESTS = (
    "xray_core_client_ws_through_xray_rs_server",
    "xray_rs_client_ws_through_xray_core_server",
    "xray_core_client_httpupgrade_through_xray_rs_server",
    "xray_rs_client_httpupgrade_through_xray_core_server",
)
TRANSPORT_TESTS = VISION_TESTS + WS_HTTPUPGRADE_TESTS
MUX_TESTS = (
    "xray_core_client_mux_through_xray_rs_server",
    "xray_rs_client_mux_through_xray_core_server",
)
XUDP_TESTS = (
    "core_client_vision_xudp_udp_through_xray_rs_server",
    "xray_rs_client_vision_xudp_udp_through_xray_core_server",
    "xray_rs_vision_xudp_loopback",
    "core_client_mux_xudp_udp_through_xray_rs_server",
    "same_source_two_destinations_keep_independent_xudp_sessions",
)
XUDP_CORE_TO_RS_TESTS = (
    "core_client_vision_xudp_udp_through_xray_rs_server",
    "core_client_mux_xudp_udp_through_xray_rs_server",
)
XUDP_VISION_TESTS = (
    "core_client_vision_xudp_udp_through_xray_rs_server",
    "xray_rs_client_vision_xudp_udp_through_xray_core_server",
    "xray_rs_vision_xudp_loopback",
    "same_source_two_destinations_keep_independent_xudp_sessions",
)
XHTTP_TESTS = (
    "xray_core_client_xhttp_plain_through_xray_rs_server",
    "xray_rs_client_xhttp_plain_through_xray_core_server",
    "xray_core_client_xhttp_reality_through_xray_rs_server",
    "xray_rs_client_xhttp_reality_through_xray_core_server",
    "xray_rs_client_xhttp_reality_download_through_xray_core_server",
    "xray_rs_client_xhttp_plain_download_through_xray_core_server",
    "xhttp_plain_wrong_path_answers_404_like_xray_core",
    "xhttp_stream_up_survives_idle_beyond_server_heartbeat",
)
TLS_TESTS = (
    "xray_rs_client_tcp_tls_through_xray_core_server",
    "xray_rs_client_ws_tls_through_xray_core_server",
    "xray_rs_client_httpupgrade_tls_through_xray_core_server",
    "xray_rs_client_xhttp_tls_through_xray_core_server",
    "xray_core_client_tcp_tls_through_xray_rs_server",
    "xray_core_client_ws_tls_through_xray_rs_server",
    "xray_core_client_httpupgrade_tls_through_xray_rs_server",
    "xray_core_client_xhttp_tls_through_xray_rs_server",
)
GEO_REAL_TESTS = (
    "census_real_geo_assets",
    "perf_geo_section_loading",
    "perf_route_decisions_real_geo",
    "real_geo_routing_matches_xray_core",
)
GOLDEN_TESTS = (
    "golden_request_header_tcp_ipv4",
    "golden_request_header_tcp_domain",
    "golden_request_header_tcp_ipv6",
    "golden_mux_frame_sequence",
    "golden_udp_datagrams",
)
FINGERPRINT_TESTS = (
    "hybrid_and_classical_public_keys_are_serialized_independently",
    "chrome_extension_order_varies_with_fixed_grease_slots",
    "chrome_133_drops_mlkem768_without_an_encapsulation_key",
    "golden_chrome_133_matches_utls",
    "golden_firefox_148_matches_utls",
    "golden_safari_26_3_matches_utls",
)
REALITY_CLIENT_TESTS = (
    "test_xray_rs_client_to_xray_core_server",
    "test_xray_rs_client_wrong_public_key",
)
AUTH_TESTS = tuple(
    f"auth::tests::{name}"
    for name in (
        "test_session_id_plaintext_roundtrip",
        "test_session_id_encrypt_decrypt_roundtrip",
        "test_session_id_wrong_aad_fails",
        "session_id_aes256_gcm_known_answer_rejects_modified_bytes",
        "timestamp_window_has_subsecond_precision",
        "test_validate_timestamp",
        "test_validate_short_id",
        "test_validate_short_id_trailing_zeros_are_significant",
        "test_validate_short_id_edge_entries",
        "test_parse_version",
        "test_validate_version_range",
    )
)
FINAL_RULE_TESTS = tuple(
    f"final_rule::tests::{name}"
    for name in (
        "default_block_private_matches_internal_targets",
        "default_block_private_passes_public_targets",
        "default_rule_follows_inbound_protocol_mapping",
        "rule_dimensions_are_anded",
        "compile_rule_accepts_core_config_shapes",
        "compile_rule_rejects_unknown_action_and_network",
        "compile_rule_treats_empty_network_list_as_all_networks",
        "block_delay_samples_within_range_and_exchanges_bounds",
        "first_matching_rule_wins_over_default",
        "blocked_stream_swallows_writes_and_yields_eof_after_delay",
    )
)
OUTBOUND_TESTS = (
    "handler::reality::outbound::tests::reality_password_precedes_public_key_when_nonempty",
)


def file_spec(path, tests, groups=None, aliases=()):
    return {
        "path": path,
        "aliases": tuple(aliases),
        "tests": tuple(tests),
        "groups": dict(groups or {}),
    }


FILE_SPECS = (
    file_spec(
        "xray-bin/tests/transport_interop.rs",
        TRANSPORT_TESTS,
        {"vision": VISION_TESTS, "ws_httpupgrade": WS_HTTPUPGRADE_TESTS},
    ),
    file_spec(
        "xray-bin/tests/mux_interop.rs",
        MUX_TESTS,
        {"core_to_rs": ("xray_core_client_mux_through_xray_rs_server",)},
    ),
    file_spec(
        "xray-bin/tests/xudp_interop.rs",
        XUDP_TESTS,
        {"vision": XUDP_VISION_TESTS, "core_to_rs": XUDP_CORE_TO_RS_TESTS},
    ),
    file_spec("xray-bin/tests/xhttp_interop.rs", XHTTP_TESTS),
    file_spec(
        "xray-bin/tests/udp_datagram.rs",
        ("vless_udp_association_handles_fragments_adjacent_frames_and_zero_length",),
    ),
    file_spec(
        "xray-bin/tests/udp_interop.rs",
        ("udp_command_two_core_client_to_xun", "udp_command_two_xun_client_to_core"),
    ),
    file_spec(
        "xray-bin/tests/reality_routes.rs",
        (
            "ordinary_reality_uplink_reaches_echo",
            "fallback_matches_direct_echo_byte_for_byte",
            "client_version_range_routes_outside_bounds_to_fallback",
        ),
    ),
    file_spec(
        "xray-bin/tests/generation.rs",
        ("post_quantum_share_link_round_trips_into_valid_client",),
    ),
    file_spec(
        "xray-bin/tests/reality_compat.rs",
        (
            "signed_certificate_completes_handshake",
            "mismatched_certificate_verifier_rejects_handshake",
            "ordinary_tls_certificate_closes_proxy_route",
            "unknown_short_id_selects_fallback",
            "expired_client_time_selects_fallback",
            "different_server_key_selects_fallback",
            "target_and_dest_relay_identical_payloads",
            "fallback_observes_configured_upload_and_download_rates",
            "unreachable_target_closes_fallback_connection",
        ),
    ),
    file_spec(
        "xray-bin/tests/proxy_compat.rs",
        (
            "http_forward_and_connect_match_core",
            "freedom_blocks_loopback_until_explicitly_allowed",
            "invalid_protocol_closes_only_the_affected_connection",
            "packet_up_rejects_stream_shapes_then_accepts_a_packet",
        ),
    ),
    file_spec("xray-bin/tests/tls_interop.rs", TLS_TESTS),
    file_spec("xray-bin/tests/geo_real_assets.rs", GEO_REAL_TESTS),
    file_spec("xray-vless/tests/golden_vectors.rs", GOLDEN_TESTS),
    file_spec("xray-tls/tests/fingerprint_golden.rs", FINGERPRINT_TESTS),
    file_spec(
        "xray-reality/tests/xray_rs_client_test.rs",
        REALITY_CLIENT_TESTS,
        {"success": ("test_xray_rs_client_to_xray_core_server",)},
    ),
    file_spec(
        "xray-reality/src/lib.rs",
        AUTH_TESTS,
        {
            "short_id": (
                "auth::tests::test_validate_short_id",
                "auth::tests::test_validate_short_id_trailing_zeros_are_significant",
                "auth::tests::test_validate_short_id_edge_entries",
            ),
            "timestamp": ("auth::tests::test_validate_timestamp",),
            "session_aad": (
                "auth::tests::test_session_id_wrong_aad_fails",
                "auth::tests::session_id_aes256_gcm_known_answer_rejects_modified_bytes",
            ),
        },
        aliases=("xray-reality/src/auth.rs",),
    ),
    file_spec(
        "xray-proxy/src/lib.rs",
        FINAL_RULE_TESTS,
        aliases=("xray-proxy/src/final_rule.rs",),
    ),
    file_spec(
        "xray-proxy/src/lib.rs",
        OUTBOUND_TESTS,
        aliases=("xray-proxy/src/handler/reality/outbound.rs",),
    ),
)

REALITY_ROW = "REALITY 握手与会话认证（双向）"
MLKEM_ROW = "ML-KEM 混合密钥交换（≥v26.10.17 服务端强制 share）"
CERT_ROW = "临时证书与签名验证（含 ML-DSA-65）"
VISION_ROW = "Vision 流控（双向）"
WS_ROW = "WebSocket / HTTPUpgrade（security=none 四臂）"

ROW_GROUPS = {
    ("vless.reality", "mux_interop.rs"): "core_to_rs",
    ("vless.reality", "xudp_interop.rs"): "core_to_rs",
    ("vless.mlkem", "xray_rs_client_test.rs"): "success",
    ("vless.certificates", "xray_rs_client_test.rs"): "success",
    ("vless.vision", "transport_interop.rs"): "vision",
    ("vless.vision", "xudp_interop.rs"): "vision",
    ("vless.ws_httpupgrade", "transport_interop.rs"): "ws_httpupgrade",
    ("error.short_id", "xray-reality/src/lib.rs"): "short_id",
    ("error.timestamp", "xray-reality/src/lib.rs"): "timestamp",
    ("error.auth_decrypt", "xray-reality/src/lib.rs"): "session_aad",
}

LEGACY_ROW_GROUPS = {
    (REALITY_ROW, "mux_interop.rs"): "core_to_rs",
    (REALITY_ROW, "xudp_interop.rs"): "core_to_rs",
    (MLKEM_ROW, "xray_rs_client_test.rs"): "success",
    (CERT_ROW, "xray_rs_client_test.rs"): "success",
    (VISION_ROW, "transport_interop.rs"): "vision",
    (VISION_ROW, "xudp_interop.rs"): "vision",
    (WS_ROW, "transport_interop.rs"): "ws_httpupgrade",
}


def exact_specs(path):
    return [
        spec
        for spec in FILE_SPECS
        if path == spec["path"] or path in spec["aliases"]
    ]


def basename_specs(path):
    base = path.rsplit("/", 1)[-1]
    matches = []
    for spec in FILE_SPECS:
        names = (spec["path"].rsplit("/", 1)[-1],) + tuple(
            alias.rsplit("/", 1)[-1] for alias in spec["aliases"]
        )
        if base in names and spec not in matches:
            matches.append(spec)
    return matches


def specs_for_path(path):
    if "/" in path:
        return exact_specs(path), False
    matches = basename_specs(path)
    return matches, len({spec["path"] for spec in matches}) > 1


def add_expected(expected, seen, spec_path, name):
    ident = f"{spec_path}::{name}"
    if ident in seen:
        return
    seen.add(ident)
    expected.append({"id": ident, "path": spec_path, "name": name})


def row_group(item, path, spec):
    candidates = []
    for candidate in (
        path,
        path.rsplit("/", 1)[-1],
        spec["path"],
        spec["path"].rsplit("/", 1)[-1],
    ):
        if candidate not in candidates:
            candidates.append(candidate)
    ident = item.get("id")
    if ident:
        for candidate in candidates:
            key = (ident, candidate)
            if key in ROW_GROUPS:
                return ROW_GROUPS[key]
        return None
    surface = item.get("surface", "")
    for candidate in candidates:
        key = (surface, candidate)
        if key in LEGACY_ROW_GROUPS:
            return LEGACY_ROW_GROUPS[key]
    return None


def resolve_explicit(path_text, name, module):
    path = module.norm_path(path_text)
    specs, ambiguous = specs_for_path(path)
    unknown = ambiguous
    entries = []
    for spec in specs:
        if name in spec["tests"]:
            matches = [name]
        else:
            matches = [
                candidate
                for candidate in spec["tests"]
                if candidate.rsplit("::", 1)[-1] == name
            ]
        if len(matches) > 1:
            unknown = True
        for candidate in matches:
            entries.append({
                "id": f"{spec['path']}::{candidate}",
                "path": spec["path"],
                "name": candidate,
            })
    if entries:
        return entries, unknown
    if specs:
        return [], True
    if path.endswith(".rs") and "/tests/" in path:
        if basename_specs(path):
            return [], True
        return [{"id": f"{path}::{name}", "path": path, "name": name}], False
    return [], True


def resolve_bare(token):
    matches = []
    spec_paths = set()
    for spec in FILE_SPECS:
        for name in spec["tests"]:
            short = name.rsplit("::", 1)[-1]
            if fnmatch.fnmatchcase(short, token):
                matches.append((spec["path"], name))
                spec_paths.add(id(spec))
    return matches, len(spec_paths) > 1


def expected_from_item(item, module):
    expected = []
    seen = set()
    unknown = False
    bare = []
    explicit = []
    files = []
    for raw in item["entrypoints"]:
        text = raw.strip()
        if "::" in text:
            explicit.append(text)
        elif "/" in text or text.endswith(".rs"):
            files.append(text)
        else:
            bare.append(text)
    for token in bare:
        matches, ambiguous = resolve_bare(token)
        unknown = unknown or ambiguous
        if not matches:
            unknown = True
            continue
        for path, name in matches:
            add_expected(expected, seen, path, name)
    for text in explicit:
        path_text, name = text.split("::", 1)
        entries, bad = resolve_explicit(path_text, name, module)
        unknown = unknown or bad
        for entry in entries:
            add_expected(expected, seen, entry["path"], entry["name"])
    for text in files:
        path = module.norm_path(text)
        specs, ambiguous = specs_for_path(path)
        unknown = unknown or ambiguous
        if not specs:
            unknown = True
            continue
        for spec in specs:
            group = row_group(item, path, spec)
            if group is None:
                if not item.get("id") and spec["groups"]:
                    unknown = True
                    continue
                names = spec["tests"]
            else:
                names = spec["groups"].get(group)
                if names is None:
                    unknown = True
                    continue
            for name in names:
                add_expected(expected, seen, spec["path"], name)
    return expected, unknown


def configured_core_bin(root):
    configured = os.environ.get("XRAY_CORE_BIN")
    if configured:
        return configured
    return str(Path(root) / "xray-core-bin" / "xray")


def reconcile(report, results_path, root):
    module = load_results_module()
    doc_pinned = report["pinned"]
    loaded = module.load_results(results_path)
    current_platform = module.platform_id()
    current_head = module.git_head(root)
    current_digest = module.worktree_digest(root, exclude=[results_path])
    configured = configured_core_bin(root)
    current_sha = module.core_sha256(configured)
    local_pinned = module.pinned_version(root, configured)
    recorded_sha = loaded["core_sha256"]
    gate_status = loaded["gate_status"]
    stale_reasons = []
    if loaded["platform"] != current_platform:
        stale_reasons.append("platform")
    if loaded["git_head"] != current_head:
        stale_reasons.append("git_head")
    if loaded["worktree_digest"] != current_digest:
        stale_reasons.append("worktree")
    if (
        module.normalize_pinned(loaded["pinned"]) != module.normalize_pinned(doc_pinned)
        or module.normalize_pinned(local_pinned) != module.normalize_pinned(doc_pinned)
    ):
        stale_reasons.append("pinned")
    if not recorded_sha or not current_sha or recorded_sha != current_sha:
        stale_reasons.append("core_sha256")
    fresh = not stale_reasons

    entries = loaded["tests"]
    entry_index = {(entry["path"], entry["name"]): entry for entry in entries}
    for entry in entries:
        entry["matched"] = False
        if not fresh or entry["status"] == "STALE":
            entry["effective_status"] = "STALE"
        else:
            entry["effective_status"] = entry["status"]

    counts = {status: 0 for status in module.STATUS_VALUES}
    matched_entries = set()
    all_expected_ids = set()
    all_stale = False

    for group in report["groups"]:
        for item in group["items"]:
            expected, unknown_file = expected_from_item(item, module)
            all_expected_ids.update(expect["id"] for expect in expected)
            tests_out = []
            missing = []
            used = set()
            matched_statuses = []
            observed = 0
            for expect in expected:
                entry = entry_index.get((expect["path"], expect["name"]))
                if entry is None:
                    missing.append(expect["id"])
                    tests_out.append({
                        "id": expect["id"],
                        "name": expect["name"],
                        "path": expect["path"],
                        "status": "NOT-RUN",
                    })
                    matched_statuses.append("NOT-RUN")
                    continue
                entry["matched"] = True
                observed += 1
                matched_entries.add(id(entry))
                key = (entry["path"], entry["name"])
                if key in used:
                    continue
                used.add(key)
                status = entry["effective_status"]
                matched_statuses.append(status)
                tests_out.append({
                    "id": entry["id"],
                    "name": entry["name"],
                    "path": entry["path"],
                    "status": status,
                    "raw_status": entry["status"],
                })

            complete = not missing and not unknown_file
            partial = bool(item["partial"])
            if item["coverage"] == "uncovered":
                status = "NOT-RUN"
            elif any(value == "FAIL" for value in matched_statuses):
                status = "FAIL"
            elif not fresh:
                status = "STALE" if observed else "NOT-RUN"
            elif unknown_file:
                status = "NOT-RUN"
            elif any(value == "STALE" for value in matched_statuses):
                status = "STALE"
                all_stale = True
            elif not matched_statuses or partial or not complete:
                status = "NOT-RUN"
            elif any(value == "NOT-RUN" for value in matched_statuses):
                status = "NOT-RUN"
            elif any(value == "SKIP" for value in matched_statuses):
                status = "SKIP"
            else:
                status = "PASS"
            complete = complete and status == "PASS" and not partial
            counts[status] += 1
            item["status"] = status
            item["tests"] = tests_out
            item["result"] = {
                "expected": len(expected),
                "matched": len(used),
                "passed": sum(1 for value in matched_statuses if value == "PASS"),
                "failed": sum(1 for value in matched_statuses if value == "FAIL"),
                "skipped": sum(1 for value in matched_statuses if value == "SKIP"),
                "not_run": sum(1 for value in matched_statuses if value == "NOT-RUN"),
                "stale": sum(1 for value in matched_statuses if value == "STALE"),
                "missing": missing,
                "complete": complete,
                "partial": partial or not complete,
                "unknown_file": unknown_file,
            }

    unmatched_count = sum(1 for entry in entries if not entry["matched"])
    items = [item for group in report["groups"] for item in group["items"]]
    gate_failed = gate_status == "FAIL"
    if gate_failed or any(item.get("status") == "FAIL" for item in items):
        overall = "FAIL"
    elif not fresh:
        overall = "STALE" if any(item.get("status") == "STALE" for item in items) else "NOT-RUN"
    elif all(item.get("status") == "PASS" for item in items):
        overall = "PASS"
    elif any(item.get("status") == "STALE" for item in items):
        overall = "STALE"
    elif any(item.get("status") == "NOT-RUN" for item in items):
        overall = "NOT-RUN"
    elif any(item.get("status") == "SKIP" for item in items):
        overall = "SKIP"
    else:
        overall = "NOT-RUN"
    stale = bool(stale_reasons) or all_stale
    expected_total = len(all_expected_ids)
    matched_unique = [entry for entry in entries if entry.get("matched")]
    matched_status_counts = {
        status: sum(
            1 for entry in matched_unique
            if entry["effective_status"] == status
        )
        for status in ("PASS", "FAIL", "SKIP", "NOT-RUN", "STALE")
    }

    execution = {
        "mode": "results",
        "source": str(results_path),
        "fresh": fresh,
        "stale": stale,
        "stale_reasons": stale_reasons,
        "gate_status": gate_status,
        "metadata": {
            "platform": current_platform,
            "git_head": current_head,
            "worktree_digest": current_digest,
            "pinned": doc_pinned,
            "core_sha256": current_sha,
        },
        "results_metadata": {
            "platform": loaded["platform"],
            "git_head": loaded["git_head"],
            "worktree_digest": loaded["worktree_digest"],
            "pinned": loaded["pinned"],
            "core_sha256": recorded_sha,
            "gate_status": gate_status,
        },
        "status": overall,
        "all_passed": overall == "PASS",
        "complete": overall == "PASS",
        "summary": {
            "items": len(items),
            "PASS": counts["PASS"],
            "FAIL": counts["FAIL"],
            "SKIP": counts["SKIP"],
            "NOT-RUN": counts["NOT-RUN"],
            "STALE": counts["STALE"],
            "expected_tests": expected_total,
            "matched_tests": len(matched_unique),
            "unmatched_tests": unmatched_count,
            "passed": matched_status_counts["PASS"],
            "failed": matched_status_counts["FAIL"],
            "skipped": matched_status_counts["SKIP"],
            "not_run": matched_status_counts["NOT-RUN"],
            "stale_tests": matched_status_counts["STALE"],
        },
    }
    report["execution"] = execution
    report["status"] = overall
    report["gate_status"] = gate_status
    report["fresh"] = fresh
    report["stale"] = stale
    report["stale_reasons"] = stale_reasons
    report["all_passed"] = execution["all_passed"]
    report["platform"] = current_platform
    report["git_head"] = current_head
    report["worktree_digest"] = current_digest
    return report


def render_human(report):
    lines = [
        f"matrix: schema_version={report['schema_version']} pinned={report['pinned']} source={report['source']} §{report['section']}",
        f"matrix: {report['note']}",
    ]
    for group in report["groups"]:
        lines.append(f"{group['id']} {group['title']} ({len(group['items'])})")
        for item in group["items"]:
            parts = []
            if item["cases"]:
                parts.append("cases=" + ",".join(item["cases"]))
            parts.append(f"entry={plain(item['entry'])}")
            marker = f"[{item['coverage']}]"
            if "status" in item:
                marker += f"[{item['status']}]"
            lines.append(f"  {marker} {item['surface']} | " + " | ".join(parts))
    summary = report["summary"]
    lines.append(
        "summary: "
        f"groups={summary['groups']} items={summary['items']} "
        f"entrypoint={summary['entrypoint']} partial={summary['partial']} "
        f"uncovered={summary['uncovered']}"
    )
    execution = report.get("execution")
    if isinstance(execution, dict):
        result_summary = execution["summary"]
        lines.append(
            "execution: "
            f"status={execution['status']} gate_status={execution['gate_status']} "
            f"fresh={execution['fresh']} stale={execution['stale']} "
            f"pass={result_summary['PASS']} fail={result_summary['FAIL']} "
            f"skip={result_summary['SKIP']} not_run={result_summary['NOT-RUN']} "
            f"stale_items={result_summary['STALE']} "
            f"expected_tests={result_summary['expected_tests']} "
            f"matched_tests={result_summary['matched_tests']} "
            f"unmatched_tests={result_summary['unmatched_tests']} "
            f"passed_tests={result_summary['passed']} "
            f"failed_tests={result_summary['failed']} "
            f"skipped_tests={result_summary['skipped']}"
        )
    return "\n".join(lines)


def emit_error(message, step, code, as_json):
    print(f"matrix: {message}", file=sys.stderr)
    if as_json:
        print(json.dumps({
            "schema_version": 1,
            "matrix": "compatibility",
            "status": "FAIL",
            "detail": message,
            "failed_layer": "matrix",
            "failed_step": step,
            "error_code": code,
        }, ensure_ascii=False))
    return 1


def parse_args(argv):
    if argv in ([], ["0"], ["1"], ["--json"]):
        return argv in (["1"], ["--json"]), None
    json_mode = "--json" in argv
    results = None
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--json":
            index += 1
        elif arg.startswith("--results="):
            results = arg.split("=", 1)[1]
            if not results:
                raise ValueError("--results requires a file path")
            index += 1
        elif arg == "--results":
            if index + 1 >= len(argv):
                raise ValueError("--results requires a file path")
            results = argv[index + 1]
            if not results:
                raise ValueError("--results requires a file path")
            index += 2
        else:
            raise ValueError(f"unknown argument: {arg}")
    return json_mode, results


def main(argv):
    json_mode = "--json" in argv or argv == ["1"]
    try:
        json_mode, results = parse_args(argv)
    except ValueError as exc:
        if json_mode:
            return emit_error(str(exc), "arguments", "INVALID_ARGUMENT", True)
        print(f"usage: verify-matrix.py [--json] [--results=<file>]", file=sys.stderr)
        return 2
    results_requested = results is not None
    try:
        report = parse_matrix(DOC.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return emit_error(
            str(exc), "parse_document", "MATRIX_PARSE_FAILED",
            json_mode and results_requested,
        )
    if results_requested:
        try:
            report = reconcile(report, results, ROOT)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return emit_error(
                str(exc), "reconcile_results", "RESULTS_INVALID", json_mode,
            )
    if json_mode:
        print(json.dumps(report, ensure_ascii=False))
    else:
        print(render_human(report))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
