"""Local fast-lane prerequisites and short-lived evidence for verify.sh."""

import difflib
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile
import time


TOOLS = (
    "git --version", "rustc -vV", "rustdoc --version", "cargo --version",
    "cargo fmt --version", "cargo clippy --version", "cargo nextest --version",
    "cc --version",
)
REUSE_SCOPE = "fast-workspace"


def run(command):
    return subprocess.check_output(command.split(), stderr=subprocess.PIPE, timeout=20)


def prerequisites():
    checks = {
        "python3": platform.python_version(),
        "python3 >= 3.11": sys.version_info >= (3, 11),
    }
    for command in TOOLS:
        try:
            checks[command] = run(command).decode().strip() or None
        except (OSError, subprocess.SubprocessError, UnicodeError):
            checks[command] = None
    try:
        pin = re.search(r'(?m)^channel\s*=\s*"([^"]+)"', Path("rust-toolchain.toml").read_text())
        if pin and (checks["rustc -vV"] or "").startswith(f"rustc {pin[1]} "):
            checks["rust-toolchain.toml"] = pin[1]
        else:
            checks["rust-toolchain.toml"] = None
    except OSError:
        checks["rust-toolchain.toml"] = None
    for command in ("git rev-parse HEAD", "cargo metadata --locked --no-deps --format-version 1"):
        try:
            checks[command] = hashlib.sha256(run(command)).hexdigest()
        except (OSError, subprocess.SubprocessError):
            checks[command] = None
    return checks


def validate_crate(name):
    try:
        metadata = json.loads(run("cargo metadata --locked --no-deps --format-version 1"))
        members = set(metadata["workspace_members"])
        names = sorted(p["name"] for p in metadata["packages"] if p["id"] in members)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        print("Cannot read workspace packages; run cargo metadata --locked --no-deps --format-version 1")
        return 1
    if name in names:
        return 0
    suggestion = difflib.get_close_matches(name, names, n=1)
    print(f"Unknown workspace crate: {name}. " +
          (f"Try --crate={suggestion[0]}" if suggestion else "Choose from: " + ", ".join(names)))
    return 2


def counted_nextest(args):
    summary = None
    with subprocess.Popen(["cargo", "nextest", "run", *args], stdout=sys.stderr,
                          stderr=subprocess.PIPE) as process:
        for line in process.stderr:
            sys.stderr.buffer.write(line)
            text = re.sub(rb"\x1b\[[0-9;]*m", b"", line)
            match = re.match(rb"\s*Summary\s+\[.*?\]\s+(\d+)(?:/\d+)? tests? run: (.*)", text)
            if match:
                counts = {label: int(n) for n, label in
                          re.findall(rb"(\d+) (passed|failed|skipped)", match[2])}
                if counts.get(b"passed", 0) + counts.get(b"failed", 0) == int(match[1]):
                    summary = [counts.get(key, 0) for key in (b"passed", b"failed", b"skipped")]
    print(json.dumps(summary))
    return process.returncode


def doctor(as_json, profile, started):
    checks = prerequisites()
    details = {}
    tools = []
    if profile in ("ci", "quick", "soak", "soak-release", "container", "musl", "release"):
        checks["Linux"] = platform.system() == "Linux"
    if profile in ("ci", "container"):
        tools.append("docker compose version")
    if profile in ("container", "musl"):
        checks["native amd64/arm64"] = platform.machine() in ("x86_64", "aarch64")
        tools.append("jq --version")
    if profile == "container":
        tools.extend(["docker buildx version", "docker info --format {{.ServerVersion}}"])
    if profile == "musl":
        tools.append("readelf --version")
        target = f"{platform.machine()}-unknown-linux-musl"
        try:
            libdir = run(f"rustc --target {target} --print target-libdir").decode().strip()
            checks[target] = any(Path(libdir).glob("libstd-*.rlib"))
        except (OSError, subprocess.SubprocessError, UnicodeError):
            checks[target] = False
    for command in tools:
        try:
            run(command)
            checks[command] = True
        except (OSError, subprocess.SubprocessError):
            checks[command] = False
    if profile in ("full", "release"):
        try:
            result = subprocess.run(
                [sys.executable, "scripts/verify-pinned.py", "--xray-core-bin", os.environ["XRAY_CORE_BIN"],
                 "--xray-bin", os.environ["XRAY_BIN"], "--format", "json"],
                capture_output=True, timeout=20)
            checks["pinned xray-core"] = result.returncode == 0
            details["pinned xray-core"] = json.loads(result.stdout)["detail"]
        except (OSError, subprocess.SubprocessError, ValueError, KeyError):
            checks["pinned xray-core"] = False
    if profile == "perf":
        geo = Path(os.getenv("GEO_ASSET_DIR") or "xray-core-bin/geo-assets")
        checks["xray-core executable"] = os.access(os.environ["XRAY_CORE_BIN"], os.X_OK)
        for name in ("geoip.dat", "geosite.dat"):
            checks[name] = (geo / name).is_file()
    failed = [name for name, value in checks.items() if not value]
    status = "FAIL" if failed else "PASS"
    if as_json:
        report = dict(schema_version=1, profile="doctor", target_profile=profile,
                      duration_ms=(time.monotonic_ns() - int(started)) // 1_000_000,
                      status=status, failed=failed, checks=checks, details=details)
        if failed:
            report.update(
                failed_layer="doctor",
                failed_step="prerequisites",
                error_code="PREREQUISITES_MISSING",
            )
        print(json.dumps(report))
    else:
        for name, value in checks.items():
            version = f": {value.splitlines()[0]}" if value and (name in TOOLS or name == "python3") else ""
            print(f"{'PASS' if value else 'FAIL'}  {name}{version}")
            if name in details:
                print(f"      {details[name]}")
    return int(bool(failed))


def pinned_marker(root):
    try:
        text = (root / "docs/06-compatibility.md").read_text(encoding="utf-8")
        match = re.search(r"(?m)^\s*xray-core:\s*(v[0-9][0-9A-Za-z.+-]*)", text)
        return match.group(1) if match else ""
    except OSError:
        return ""


def fingerprint():
    checks = prerequisites()
    if not all(checks.values()):
        raise ValueError("prerequisite unavailable; run --doctor")
    root = Path.cwd()
    digest = hashlib.sha256()

    def add(data):
        digest.update(hashlib.sha256(data).digest())

    env = {k: v for k, v in os.environ.items() if k not in ("SHLVL", "_")}
    add(json.dumps(
        [REUSE_SCOPE, pinned_marker(root), str(root), platform.uname(), checks, env],
        sort_keys=True,
    ).encode())
    add(run("git ls-files --stage -z"))
    files = run("git ls-files --cached --others --exclude-standard -z")
    files += run("git ls-files --others --ignored --exclude-standard -z -- crates docs scripts .cargo .config")
    paths = {Path(os.fsdecode(name)) for name in files.split(b"\0") if name}
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    for directory in [cargo_home, *(base / ".cargo" for base in (root, *root.parents))]:
        paths.update(directory / name for name in ("config", "config.toml"))
    for path in sorted(paths):
        add(os.fsencode(path))
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            add(b"missing")
            continue
        if not stat.S_ISREG(mode):
            raise ValueError("unsupported worktree entry")
        add(str(mode).encode())
        add(path.read_bytes())
    return digest.hexdigest()


def evidence(action, expected):
    receipt = Path(os.fsdecode(run("git rev-parse --absolute-git-dir").rstrip(b"\n"))) / "xun-local-fast"
    key = fingerprint()
    if action == "lookup":
        try:
            stamp, _, saved = receipt.read_bytes().partition(b":")
            if saved == key.encode() and stamp.isdigit() and 0 <= time.time() - int(stamp) < 900:
                print("hit")
                return
            receipt.unlink()
        except FileNotFoundError:
            pass
        print(key)
    elif key == expected:
        with tempfile.NamedTemporaryFile(dir=receipt.parent, delete=False) as tmp:
            tmp.write(f"{int(time.time())}:{key}".encode())
        os.replace(tmp.name, receipt)
    else:
        print("fast evidence not saved: inputs changed during verification", file=sys.stderr)


if __name__ == "__main__":
    if sys.argv[1] == "doctor":
        sys.exit(doctor(sys.argv[2] == "1", sys.argv[3], sys.argv[4]))
    if sys.argv[1] == "crate":
        sys.exit(validate_crate(sys.argv[2]))
    if sys.argv[1] == "nextest":
        sys.exit(counted_nextest(sys.argv[2:]))
    try:
        evidence(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"local evidence unavailable: {exc}", file=sys.stderr)
        sys.exit(1)
