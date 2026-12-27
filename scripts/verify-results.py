#!/usr/bin/env python3
"""Collect and load machine-readable results for verify.sh and verify-matrix.py."""

import argparse
import hashlib
import json
import os
import platform
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

SCHEMA_VERSION = 1
RESULT_KIND = "xun-verify-results"
STATUS_VALUES = ("PASS", "FAIL", "SKIP", "NOT-RUN", "STALE")
STATUS_PRIORITY = {"NOT-RUN": 1, "SKIP": 2, "PASS": 3, "FAIL": 4}
EVENT_STATUS = {
    "started": "NOT-RUN",
    "ok": "PASS",
    "passed": "PASS",
    "pass": "PASS",
    "failed": "FAIL",
    "fail": "FAIL",
    "timeout": "FAIL",
    "leak": "FAIL",
    "error": "FAIL",
    "ignored": "SKIP",
    "skipped": "SKIP",
    "skip": "SKIP",
}
METADATA_KEYS = ("platform", "git_head", "worktree_digest", "pinned", "core_sha256")


def platform_id():
    return f"{platform.system().lower()}-{platform.machine().lower()}"


def normalize_pinned(value):
    if value is None:
        return ""
    text = str(value).strip()
    if text.startswith(("v", "V")):
        text = text[1:]
    return text


def norm_path(value):
    if value is None:
        return ""
    text = str(value).strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    if text.startswith("crates/"):
        text = text[len("crates/"):]
    return text


def git_head(root):
    try:
        return subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def worktree_digest(root, exclude=()):
    root = Path(root)
    resolved_root = root.resolve()
    exclusions = set()
    for candidate in exclude:
        if not candidate:
            continue
        try:
            exclusions.add(Path(candidate).resolve().relative_to(resolved_root).as_posix())
        except (OSError, ValueError):
            continue

    def skipped(relative):
        return any(
            relative == path or relative.startswith(path.rstrip("/") + "/")
            for path in exclusions
        )

    digest = hashlib.sha256()
    names = []
    try:
        output = subprocess.check_output(
            [
                "git", "-C", str(root), "ls-files", "--cached", "--others",
                "--exclude-standard", "-z",
            ],
            stderr=subprocess.DEVNULL,
        )
        names = sorted({os.fsdecode(name) for name in output.split(b"\0") if name})
        digest.update(b"git\0")
    except (OSError, subprocess.CalledProcessError):
        for directory, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(
                name for name in dirnames
                if name not in (".git", "target")
                and not (Path(directory) / name).is_symlink()
            )
            for filename in sorted(filenames):
                names.append((Path(directory) / filename).relative_to(root).as_posix())
        names = sorted(set(names))
        digest.update(b"walk\0")
    for relative in names:
        if skipped(relative):
            continue
        path = root / relative
        digest.update(relative.encode("utf-8", "surrogateescape") + b"\0")
        try:
            info = path.lstat()
        except OSError:
            digest.update(b"missing\0")
            continue
        if stat.S_ISLNK(info.st_mode):
            digest.update(b"L" + str(info.st_mode).encode() + b"\0")
            try:
                digest.update(os.fsencode(os.readlink(path)) + b"\0")
            except OSError:
                digest.update(b"?\0")
        elif stat.S_ISREG(info.st_mode):
            digest.update(b"F" + str(info.st_mode).encode() + b"\0")
            try:
                digest.update(path.read_bytes())
            except OSError:
                digest.update(b"?")
            digest.update(b"\0")
        else:
            digest.update(b"O" + str(info.st_mode).encode() + b"\0")
    return digest.hexdigest()


def core_sha256(bin_path):
    if not bin_path:
        return ""
    path = Path(bin_path)
    try:
        if not path.is_file():
            return ""
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return ""


def pinned_version(root, xray_core_bin):
    if xray_core_bin:
        version_file = Path(xray_core_bin).parent / "VERSION.txt"
        try:
            first = version_file.read_text(encoding="utf-8").splitlines()[0]
            match = re.search(r"v([0-9][0-9A-Za-z.+-]*)", first)
            if match:
                return "v" + match.group(1)
        except (OSError, IndexError):
            pass
    try:
        text = (Path(root) / "docs/06-compatibility.md").read_text(encoding="utf-8")
        match = re.search(r"(?m)^\s*xray-core:\s*(v[0-9][0-9A-Za-z.+-]*)", text)
        if match:
            return match.group(1)
    except OSError:
        pass
    return "unknown"


def package_name(root, package):
    variants = (package, package.replace("-", "_"), package.replace("_", "-"))
    for name in variants:
        for directory in (Path(root) / "crates" / name, Path(root) / name):
            if directory.is_dir():
                return norm_path(directory.relative_to(root).as_posix())
    return norm_path(package)


def resolve_result_path(root, package, target, kind):
    package_dir = package_name(root, package)
    target = str(target or "").strip().removesuffix(".rs")
    kind = str(kind or "").strip().lower()
    if "/" in target:
        prefix, rest = target.split("/", 1)
        if prefix in ("test", "tests", "bin", "lib", "example", "bench"):
            kind = kind or prefix
            target = rest
    if kind in ("test", "tests", "integration-test"):
        return f"{package_dir}/tests/{target}.rs"
    if kind in ("lib", "proc-macro", "proc_macro"):
        return f"{package_dir}/src/lib.rs"
    if kind == "bin":
        return f"{package_dir}/src/bin/{target}.rs"
    if kind == "example":
        return f"{package_dir}/examples/{target}.rs"
    if kind == "bench":
        return f"{package_dir}/benches/{target}.rs"
    return f"{package_dir}/{target}"


def parse_event_name(raw_name):
    if not isinstance(raw_name, str) or "$" not in raw_name:
        return None
    prefix, test_name = raw_name.split("$", 1)
    if "::" not in prefix:
        return None
    crate, binary = prefix.split("::", 1)
    crate = crate.strip()
    binary = binary.strip()
    test_name = test_name.strip()
    if not (crate and binary and test_name):
        return None
    return crate, binary, test_name


def suite_metadata(event):
    meta = event.get("nextest")
    if not isinstance(meta, dict):
        return None
    crate = str(meta.get("crate") or "").strip()
    binary = str(meta.get("test_binary") or "").strip()
    kind = str(meta.get("kind") or "").strip()
    if not (crate and binary and kind):
        return None
    return crate, binary, kind


def parse_nextest_fragments(fragments_dir, root):
    tests = {}
    if not fragments_dir or not Path(fragments_dir).is_dir():
        return []
    for fragment in sorted(Path(fragments_dir).glob("*.jsonl")):
        try:
            handle = fragment.open(encoding="utf-8", errors="replace")
        except OSError:
            continue
        suite_meta = {}
        active = {}
        with handle:
            for line in handle:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(event, dict):
                    continue
                event_type = event.get("type")
                if event_type == "suite":
                    meta = suite_metadata(event)
                    if meta is None:
                        continue
                    crate, binary, kind = meta
                    key = (crate, binary)
                    suite_meta[key] = meta
                    event_kind = str(event.get("event", "")).lower()
                    if event_kind == "started":
                        active.setdefault(key, []).append({"pending": []})
                    elif event_kind in ("ok", "failed"):
                        stack = active.get(key)
                        instance = stack.pop() if stack else None
                        ignored = event.get("ignored")
                        if instance is None or not isinstance(ignored, int):
                            continue
                        unresolved = []
                        for ident in instance["pending"]:
                            entry = tests.get(ident)
                            if entry is not None and entry["status"] == "NOT-RUN":
                                if ident not in unresolved:
                                    unresolved.append(ident)
                        if ignored > 0 and 0 < len(unresolved) <= ignored:
                            for ident in unresolved:
                                tests[ident]["status"] = "SKIP"
                    continue
                if event_type != "test":
                    continue
                raw_name = event.get("name")
                parsed = parse_event_name(raw_name)
                if parsed is None:
                    continue
                crate, binary, test_name = parsed
                key = (crate, binary)
                meta = suite_meta.get(key)
                if meta is None:
                    continue
                _, _, kind = meta
                path = resolve_result_path(root, crate, binary, kind)
                ident = f"{path}::{test_name}"
                event_kind = str(event.get("event", "")).lower()
                status = EVENT_STATUS.get(event_kind)
                if status is None:
                    continue
                entry = tests.get(ident)
                if entry is None:
                    entry = {
                        "id": ident,
                        "name": test_name,
                        "path": path,
                        "binary_id": f"{crate}::{binary}",
                        "package": crate,
                        "status": status,
                    }
                    tests[ident] = entry
                elif STATUS_PRIORITY[status] >= STATUS_PRIORITY[entry["status"]]:
                    entry["status"] = status
                if event_kind == "started":
                    stack = active.get(key)
                    if stack and ident not in stack[-1]["pending"]:
                        stack[-1]["pending"].append(ident)
    return [tests[key] for key in sorted(tests)]


def validate_relative_path(path):
    if not isinstance(path, str) or not path:
        raise ValueError("results test path must be a non-empty string")
    if path.startswith("/") or "\\" in path:
        raise ValueError("results test path must be a normalized relative path")
    if norm_path(path) != path:
        raise ValueError("results test path must be a normalized relative path")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("results test path must not contain empty or dot segments")


def resolve_results_target(root, results_path):
    if results_path is None or not str(results_path).strip():
        raise ValueError("results path is required")
    root_path = Path(root).resolve()
    raw = Path(str(results_path))
    if not raw.is_absolute():
        raw = root_path / raw
    raw = Path(os.path.abspath(os.fspath(raw)))

    try:
        lexical_relative = raw.relative_to(root_path)
    except ValueError:
        lexical_relative = None
    if lexical_relative is not None:
        current = root_path
        for part in lexical_relative.parts:
            current = current / part
            try:
                info = current.lstat()
            except FileNotFoundError:
                break
            if stat.S_ISLNK(info.st_mode):
                raise ValueError("results path must not traverse symlinks")
    else:
        try:
            info = raw.lstat()
        except FileNotFoundError:
            info = None
        if info is not None and stat.S_ISLNK(info.st_mode):
            raise ValueError("results path must not be a symlink")

    target = raw.resolve(strict=False)
    if target == root_path or target.is_dir():
        raise ValueError("results path is a directory")

    try:
        info = target.lstat()
    except FileNotFoundError:
        info = None
    if info is not None:
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("results path must not be a symlink")
        if stat.S_ISDIR(info.st_mode):
            raise ValueError("results path is a directory")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("results path must be a regular file")

    try:
        relative = target.relative_to(root_path).as_posix()
    except ValueError:
        relative = None
    if relative is not None:
        if relative == "." or relative == ".git" or relative.startswith(".git/"):
            raise ValueError("results path is inside .git")
        try:
            tracked = subprocess.run(
                ["git", "-C", str(root_path), "ls-files", "--error-unmatch", "--", relative],
                stderr=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                check=False,
            )
            if tracked.returncode == 0:
                raise ValueError("refusing to overwrite a tracked file")
        except OSError:
            pass

    if info is not None:
        load_results(target)
    return target


def validate_output_path(root, results_path):
    return resolve_results_target(root, results_path)


def metadata_snapshot(root, xray_core_bin, results_path=None, results_temp=None):
    exclude = []
    if results_path:
        exclude.append(Path(results_path).resolve(strict=False))
    if results_temp:
        exclude.append(Path(results_temp).resolve(strict=False))
    return {
        "platform": platform_id(),
        "git_head": git_head(root),
        "worktree_digest": worktree_digest(root, exclude=exclude),
        "pinned": pinned_version(root, xray_core_bin),
        "core_sha256": core_sha256(xray_core_bin),
    }


def load_metadata(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError("metadata snapshot must be valid JSON") from exc
    if not isinstance(data, dict):
        raise ValueError("metadata snapshot must be a JSON object")
    for key in METADATA_KEYS:
        if not isinstance(data.get(key), str):
            raise ValueError(f"metadata snapshot field {key} must be a string")
    return {key: data[key] for key in METADATA_KEYS}


def atomic_write_report(root, target, report):
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.tmp.", dir=str(target.parent)
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        validate_output_path(root, str(target))
        os.replace(temporary, target)
        temporary = None
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except OSError:
                pass
    try:
        directory_fd = os.open(str(target.parent), os.O_RDONLY)
    except OSError:
        directory_fd = None
    if directory_fd is not None:
        try:
            os.fsync(directory_fd)
        except OSError:
            pass
        finally:
            os.close(directory_fd)


def write_results_file(
    root,
    results_path,
    fragments_dir,
    profile,
    gate_status,
    xray_core_bin,
    initial_metadata_path,
    results_temp=None,
):
    if profile != "full":
        raise ValueError("results require profile=full")
    if gate_status not in ("PASS", "FAIL"):
        raise ValueError("results gate_status must be PASS or FAIL")
    target = validate_output_path(root, results_path)
    initial = load_metadata(initial_metadata_path)
    tests = parse_nextest_fragments(fragments_dir, root)
    if not tests:
        raise ValueError("no test results collected")
    metadata = metadata_snapshot(root, xray_core_bin, target, results_temp)
    changed = []
    for key in METADATA_KEYS:
        left = initial[key]
        right = metadata[key]
        if key == "pinned":
            left = normalize_pinned(left)
            right = normalize_pinned(right)
        if left != right:
            changed.append(key)
    if changed:
        raise ValueError(
            "repository metadata changed during verification: " + ", ".join(changed)
        )
    report = {
        "schema_version": SCHEMA_VERSION,
        "kind": RESULT_KIND,
        "profile": profile,
        "gate_status": gate_status,
        "platform": metadata["platform"],
        "git_head": metadata["git_head"],
        "worktree_digest": metadata["worktree_digest"],
        "pinned": metadata["pinned"],
        "core_sha256": metadata["core_sha256"],
        "tests": tests,
    }
    atomic_write_report(root, target, report)
    return report


def parse_status(value):
    if not isinstance(value, str) or value not in STATUS_VALUES:
        raise ValueError(f"invalid test status: {value}")
    return value


def load_results(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("results file must contain a JSON object")
    if data.get("schema_version") != SCHEMA_VERSION or data.get("kind") != RESULT_KIND:
        raise ValueError("unsupported results schema")
    for key in ("profile", "gate_status", "platform", "git_head", "worktree_digest", "pinned", "core_sha256"):
        if not isinstance(data.get(key), str):
            raise ValueError(f"results field {key} must be a string")
    if data["profile"] != "full":
        raise ValueError("results profile must be full")
    if data["gate_status"] not in ("PASS", "FAIL"):
        raise ValueError("results gate_status must be PASS or FAIL")
    raw_tests = data.get("tests")
    if not isinstance(raw_tests, list) or not raw_tests:
        raise ValueError("results field tests must be a non-empty list")
    tests = []
    seen = set()
    for raw in raw_tests:
        if not isinstance(raw, dict):
            raise ValueError("results test entry must be an object")
        for key in ("id", "name", "path", "binary_id", "package"):
            if not isinstance(raw.get(key), str) or not raw[key]:
                raise ValueError(f"results test field {key} must be a non-empty string")
        validate_relative_path(raw["path"])
        name = raw["name"]
        if name != name.strip() or "\x00" in name:
            raise ValueError("results test name must be normalized")
        ident = f"{raw['path']}::{name}"
        if raw["id"] != ident:
            raise ValueError("results test id must equal path::name")
        if ident in seen:
            raise ValueError(f"duplicate results test: {ident}")
        seen.add(ident)
        status = parse_status(raw.get("status"))
        tests.append({
            "id": ident,
            "name": name,
            "path": raw["path"],
            "binary_id": raw["binary_id"],
            "package": raw["package"],
            "status": status,
        })
    return {
        "profile": data["profile"],
        "gate_status": data["gate_status"],
        "platform": data["platform"],
        "git_head": data["git_head"],
        "worktree_digest": data["worktree_digest"],
        "pinned": data["pinned"],
        "core_sha256": data["core_sha256"],
        "tests": tests,
    }


def main(argv):
    parser = argparse.ArgumentParser(prog="verify-results.py")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check-path")
    check.add_argument("--root", default=".")
    check.add_argument("--results", required=True)
    snap = sub.add_parser("snapshot")
    snap.add_argument("--root", default=".")
    snap.add_argument("--results", required=True)
    snap.add_argument("--xray-core-bin", default="")
    snap.add_argument("--results-temp", default="")
    collect = sub.add_parser("collect")
    collect.add_argument("--root", default=".")
    collect.add_argument("--results", required=True)
    collect.add_argument("--fragments", default="")
    collect.add_argument("--profile", required=True)
    collect.add_argument("--gate-status", required=True, choices=("PASS", "FAIL"))
    collect.add_argument("--xray-core-bin", default="")
    collect.add_argument("--initial-metadata", required=True)
    collect.add_argument("--results-temp", default="")
    args = parser.parse_args(argv)
    try:
        if args.command == "check-path":
            validate_output_path(args.root, args.results)
        elif args.command == "snapshot":
            target = validate_output_path(args.root, args.results)
            metadata = metadata_snapshot(
                args.root,
                args.xray_core_bin,
                target,
                args.results_temp or None,
            )
            print(json.dumps(metadata, ensure_ascii=False))
        else:
            write_results_file(
                args.root,
                args.results,
                args.fragments or None,
                args.profile,
                args.gate_status,
                args.xray_core_bin,
                args.initial_metadata,
                args.results_temp or None,
            )
    except (OSError, ValueError) as exc:
        print(f"verify-results: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
