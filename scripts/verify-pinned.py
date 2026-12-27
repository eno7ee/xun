#!/usr/bin/env python3
"""Shared pinned xray-core precondition for full, release and collection gates."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True


def load_results_module():
    path = Path(__file__).resolve().parent / "verify-results.py"
    spec = importlib.util.spec_from_file_location("verify_results", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def parse_version(text, require_v):
    if not text:
        return ""
    lines = text.splitlines()
    first = lines[0] if lines else ""
    if require_v:
        match = re.search(r"v([0-9][0-9A-Za-z.+-]*)", first)
        return "v" + match.group(1) if match else ""
    match = re.search(r"([0-9]+(?:\.[0-9]+)+(?:[-+][0-9A-Za-z.+-]+)?)", first)
    return match.group(1) if match else ""


def same_binary(left, right):
    if not left:
        return True
    return os.path.realpath(os.path.abspath(left)) == os.path.realpath(os.path.abspath(right))


def preflight(root, xray_core_bin, xray_bin, on_missing, external_addr):
    report = {
        "status": "FAIL",
        "code": "PREFLIGHT_FAILED",
        "pinned": "unknown",
        "local": "unknown",
        "actual": "unknown",
        "detail": "pinned xray-core precondition failed",
    }

    def finish(status, code, detail):
        report.update(status=status, code=code, detail=detail)
        return report

    if external_addr:
        return finish(
            "FAIL",
            "EXTERNAL_REALITY_SERVER",
            "XRAY_REALITY_SERVER_ADDR is set; pinned verification requires the local pinned peer",
        )

    if not same_binary(xray_bin, xray_core_bin):
        return finish(
            "FAIL",
            "XRAY_BIN_MISMATCH",
            f"XRAY_BIN ({xray_bin}) does not match XRAY_CORE_BIN ({xray_core_bin})",
        )

    module = load_results_module()
    pinned_raw = module.pinned_version(root, None)
    pinned = module.normalize_pinned(pinned_raw)
    if not re.fullmatch(r"[0-9][0-9A-Za-z.+-]*", pinned):
        return finish(
            "FAIL",
            "PINNED_VERSION_MISSING",
            "pinned xray-core version not found in docs/06-compatibility.md",
        )
    report["pinned"] = pinned
    report["local"] = "unknown"
    report["actual"] = "unknown"

    core = Path(xray_core_bin) if xray_core_bin else None
    if core is None or not core.is_file() or not os.access(core, os.X_OK):
        path = xray_core_bin or "unknown"
        detail = (
            f"xray-core binary not found at {path}; set XRAY_CORE_BIN to a pinned binary"
        )
        if on_missing == "fail":
            return finish("FAIL", "MISSING_ASSET", detail)
        if on_missing == "not-run":
            return finish("NOT-RUN", "MISSING_ASSET", detail)
        return finish("SKIP", "MISSING_ASSET", detail)

    version_file = core.parent / "VERSION.txt"
    try:
        local_line = version_file.read_text(encoding="utf-8").splitlines()[0]
        local_raw = parse_version(local_line, True)
    except (OSError, IndexError):
        local_raw = ""
    local = module.normalize_pinned(local_raw)
    if local:
        report["local"] = local
    if not local or local != pinned:
        return finish(
            "FAIL",
            "VERSION_MISMATCH",
            "pinned xray-core mismatch: docs/06-compatibility.md=v"
            f"{pinned} VERSION.txt={local or 'unknown'} at {core}",
        )

    actual = ""
    try:
        result = subprocess.run(
            [str(core), "version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=15,
            check=False,
        )
        actual = parse_version(result.stdout, False)
        returncode = result.returncode
    except (OSError, subprocess.SubprocessError, UnicodeError):
        actual = ""
        returncode = None
    if actual:
        report["actual"] = actual
    if returncode is not None and returncode != 0:
        return finish(
            "FAIL",
            "VERSION_MISMATCH",
            f"pinned xray-core version command failed (exit {returncode}) at {core}",
        )
    if not actual or actual != pinned:
        return finish(
            "FAIL",
            "VERSION_MISMATCH",
            "pinned xray-core mismatch: docs/06-compatibility.md=v"
            f"{pinned} binary={actual or 'unknown'} at {core}",
        )

    return finish(
        "PASS",
        "OK",
        f"pinned xray-core {pinned} matches docs, VERSION.txt and binary at {core}",
    )


def emit(report, fmt):
    if fmt == "json":
        print(json.dumps(report, ensure_ascii=False))
        return
    values = (
        report["status"],
        report["code"],
        report["pinned"],
        report["local"],
        report["actual"],
        str(report["detail"]).replace("\t", " ").replace("\n", " "),
    )
    print("\t".join(values))


def main(argv):
    parser = argparse.ArgumentParser(prog="verify-pinned.py")
    parser.add_argument("--root", default=".")
    parser.add_argument("--xray-core-bin", default="")
    parser.add_argument("--xray-bin", default="")
    parser.add_argument(
        "--on-missing-asset", choices=("fail", "not-run", "skip"), default="fail"
    )
    parser.add_argument("--format", choices=("tsv", "json"), default="tsv")
    args = parser.parse_args(argv)
    report = preflight(
        args.root,
        args.xray_core_bin,
        args.xray_bin,
        args.on_missing_asset,
        os.environ.get("XRAY_REALITY_SERVER_ADDR", ""),
    )
    emit(report, args.format)
    return 1 if report["status"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
