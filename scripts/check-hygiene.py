#!/usr/bin/env python3
"""Fast-lane hygiene gate: one process, one pass per tree.

The comment ratchet, comment smells, revision-record policy, doc
cross-reference policy, markdown link resolution and section references all
read the same files. Running them as separate processes re-reads and
re-parses the tree once per check; this entry point reads every source file
once, derives the ordinary comment lines and comment text once, and evaluates
every rule from that single pass.

The individual checkers stay runnable for focused iteration; this script
reuses their scanners and rule tables so the policy text has one home.
"""
import importlib.util
import json
import re
import sys
import tempfile
import tomllib
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


COMMENTS = load("comment_ratchet", "check-comment-ratchet.py")
DOCS = load("doc_refs", "check-doc-refs.py")
REVISIONS = load("revision_records", "check-revision-records.py")
MATRIX = load("matrix", "verify-matrix.py")

MD_LINK = re.compile(r"\]\(([^)]+)\)")
HEADING = re.compile(r"^#{1,6}\s+(\d+(?:\.\d+)*)\b")
SECTION = re.compile(r"§(\d+(?:\.\d+)+)")
CRATE_SECTION_ITEM = re.compile(r"§(\d+\.\d+\.\d+)")
SECTION_SKIP = ("RFC", "draft-", "docs/", ".md", "01a", "discussion", "#716", "XTLS", "Basic")

FORBIDDEN_DEPENDENCIES = {"rustls", "ring", "aws-lc-rs"}
DIRECT_DEPENDENCY_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")


def comment_findings():
    """Ratchet, smell and section findings from one read of every Rust file."""
    budget = json.loads((ROOT / "scripts" / "comment-budget.json").read_text(encoding="utf-8"))
    budget = budget.get("files", {})
    counts = {}
    smells = []
    sections = []
    dates = []
    for path in sorted((ROOT / "crates").rglob("*.rs")):
        key = path.relative_to(ROOT).as_posix()
        source = path.read_text(encoding="utf-8")
        comment_lines, comment_text, string_text = COMMENTS.scan_comments(source)
        counts[key] = len(comment_lines)
        for m in CRATE_SECTION_ITEM.finditer(source):
            context = source[max(0, m.start() - 200):m.start()]
            if any(skip in context for skip in ("RFC", "draft", "01a", ".md", "docs/")):
                continue
            sections.append(f"{key}: list item written as §{m.group(1)}")
        for rel, n, category, text in COMMENTS.smell_findings_for_comments(
            key, comment_lines, comment_text
        ):
            smells.append(f"{rel}:{n}: {category}: {text}")
        dates.extend(REVISIONS.rust_findings(key, comment_text, string_text))
    total = sum(counts.values())
    over_budget = COMMENTS.budget_violations(counts, budget)
    return total, over_budget, smells, sections, dates


def section_findings(path, lines, text):
    """Doc-local link and numbered-section resolutions for one markdown file."""
    found = []
    for m in MD_LINK.finditer(text):
        target = m.group(1).split("#")[0]
        if target and not target.startswith(("http://", "https://", "mailto:")):
            if not (path.parent / target).resolve().exists():
                found.append(f"{path.relative_to(ROOT)}: broken link {target}")
    heads = {
        m.group(1)
        for m in (HEADING.match(line) for line in lines)
        if m is not None
    }
    for m in SECTION.finditer(text):
        context = text[max(0, m.start() - 200):m.start()]
        if any(skip in context for skip in SECTION_SKIP):
            continue
        if re.search(r"\b[a-z][a-z0-9-]{3,}\s*$", context):
            continue
        if m.group(1) not in heads:
            found.append(f"{path.relative_to(ROOT)}: unresolved §{m.group(1)}")
    return found


def cargo_manifest_texts(root=ROOT):
    """Root and crate manifests, read once for dependency and revision checks."""
    paths = []
    root_manifest = root / "Cargo.toml"
    if root_manifest.is_file():
        paths.append(root_manifest)
    crates = root / "crates"
    if crates.is_dir():
        paths.extend(sorted(crates.glob("*/Cargo.toml")))
    return {
        path: path.read_text(encoding="utf-8")
        for path in paths
        if path.is_file()
    }


def dependency_tables(manifest):
    for section in DIRECT_DEPENDENCY_SECTIONS:
        table = manifest.get(section)
        if isinstance(table, dict):
            yield section, table
    target = manifest.get("target")
    if isinstance(target, dict):
        for cfg, tables in sorted(target.items()):
            if not isinstance(tables, dict):
                continue
            for section in DIRECT_DEPENDENCY_SECTIONS:
                table = tables.get(section)
                if isinstance(table, dict):
                    yield f"target.'{cfg}'.{section}", table


def dependency_table_findings(rel, label, table, require_workspace):
    found = []
    for name, spec in sorted(table.items()):
        package = name
        if isinstance(spec, dict) and isinstance(spec.get("package"), str):
            package = spec["package"]
        if package in FORBIDDEN_DEPENDENCIES:
            alias = f" (aliased as {name})" if name != package else ""
            found.append(f"{rel}: [{label}] forbidden package {package}{alias}")
        if require_workspace and not (
            isinstance(spec, dict) and spec.get("workspace") is True
        ):
            found.append(f"{rel}: [{label}] {name} must use workspace = true")
    return found


def dependency_findings(root=ROOT, manifests=None):
    """Workspace and direct crate dependency policy findings."""
    if manifests is None:
        manifests = cargo_manifest_texts(root)
    found = []
    root_manifest = root / "Cargo.toml"
    if root_manifest in manifests:
        data = tomllib.loads(manifests[root_manifest])
        workspace = data.get("workspace")
        if isinstance(workspace, dict):
            deps = workspace.get("dependencies")
            if isinstance(deps, dict):
                found.extend(
                    dependency_table_findings(
                        "Cargo.toml", "workspace.dependencies", deps, False
                    )
                )
    for path, text in sorted(manifests.items()):
        if path == root_manifest:
            continue
        rel = path.relative_to(root).as_posix()
        data = tomllib.loads(text)
        for label, table in dependency_tables(data):
            found.extend(dependency_table_findings(rel, label, table, True))
    return found


def dependency_self_test():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        if dependency_findings(root=root):
            raise AssertionError("empty fixture without manifests must be skipped")

        (root / "crates" / "empty").mkdir(parents=True)
        (root / "crates" / "good").mkdir(parents=True)
        (root / "Cargo.toml").write_text(
            "[workspace]\n"
            'members = ["crates/good"]\n'
            "[workspace.dependencies]\n"
            'rustls-pki-types = "1.0"\n'
            'tokio = { version = "1", features = ["full"] }\n',
            encoding="utf-8",
        )
        (root / "crates" / "good" / "Cargo.toml").write_text(
            "[dependencies]\n"
            "tokio.workspace = true\n"
            "[dev-dependencies]\n"
            'tokio = { workspace = true, features = ["test-util"] }\n'
            "[build-dependencies]\n"
            "rustls-pki-types.workspace = true\n"
            "[target.'cfg(unix)'.dependencies]\n"
            "tokio.workspace = true\n",
            encoding="utf-8",
        )
        findings = dependency_findings(root=root)
        if findings:
            raise AssertionError(f"dependency self-test false positive: {findings}")

        (root / "Cargo.toml").write_text(
            "[workspace.dependencies]\n"
            'rustls = "0.23"\n'
            'tls = { package = "ring", version = "0.17" }\n'
            'aws-lc-rs = "1"\n'
            'rustls-pki-types = "1"\n',
            encoding="utf-8",
        )
        (root / "crates" / "good" / "Cargo.toml").write_text(
            "[dependencies]\n"
            'direct = "1"\n'
            'renamed = { package = "rustls", workspace = true }\n'
            "workspace-dep = { workspace = true, optional = true }\n"
            "[dev-dependencies]\n"
            'dev = { version = "1" }\n'
            "[build-dependencies]\n"
            "build = { workspace = false }\n"
            "[target.'cfg(unix)'.dependencies]\n"
            'target-dep = "1"\n'
            'x = { package = "aws-lc-rs", workspace = true }\n',
            encoding="utf-8",
        )
        findings = dependency_findings(root=root)
        joined = "\n".join(findings)
        expected = (
            "Cargo.toml: [workspace.dependencies] forbidden package rustls",
            "Cargo.toml: [workspace.dependencies] forbidden package ring (aliased as tls)",
            "Cargo.toml: [workspace.dependencies] forbidden package aws-lc-rs",
            "crates/good/Cargo.toml: [dependencies] direct must use workspace = true",
            "crates/good/Cargo.toml: [dependencies] forbidden package rustls (aliased as renamed)",
            "crates/good/Cargo.toml: [dev-dependencies] dev must use workspace = true",
            "crates/good/Cargo.toml: [build-dependencies] build must use workspace = true",
            "crates/good/Cargo.toml: [target.'cfg(unix)'.dependencies] target-dep must use workspace = true",
            "crates/good/Cargo.toml: [target.'cfg(unix)'.dependencies] forbidden package aws-lc-rs (aliased as x)",
        )
        for fragment in expected:
            if fragment not in joined:
                raise AssertionError(f"dependency self-test missed: {fragment}\n{joined}")
        if joined.count("must use workspace = true") != 4:
            raise AssertionError(f"dependency self-test workspace count drifted:\n{joined}")
        if "rustls-pki-types" in joined:
            raise AssertionError(f"dependency self-test flagged rustls-pki-types:\n{joined}")
    print("dependency policy self-test passed")


def doc_findings(manifest_texts=None):
    """Doc policy, revision records and link/section findings from one read per file."""
    patterns = DOCS.ban_patterns()
    banned = []
    references = []
    revision = []
    docs_paths = sorted(DOCS.DOCS.rglob("*.md"))
    targets = sorted(set(REVISIONS.doc_targets()) | set(docs_paths))
    texts = {path: path.read_text(encoding="utf-8") for path in targets}
    for path in docs_paths:
        text = texts[path]
        lines = text.splitlines()
        spans = DOCS.whitelist_spans(path, lines)
        for i, line in enumerate(lines):
            if any(a <= i < b for a, b in spans):
                continue
            rules = DOCS.line_rules(line, patterns)
            if rules:
                banned.append(
                    f"{path.relative_to(ROOT)}:{i + 1}: [{','.join(rules)}] {line.strip()}"
                )
        references.extend(section_findings(path, lines, text))
    for name in ("AGENTS.md", "GLOSSARY.md"):
        path = ROOT / name
        text = texts[path]
        references.extend(section_findings(path, text.splitlines(), text))
    for path in targets:
        revision.extend(REVISIONS.doc_violations(path, texts[path]))
    cached = manifest_texts or {}
    for path in REVISIONS.hash_targets():
        text = cached.get(path)
        if text is None:
            text = path.read_text(encoding="utf-8")
        rel = path.relative_to(ROOT).as_posix()
        revision.extend(
            REVISIONS.hash_findings_for(rel, text, REVISIONS.hash_dialect(path), COMMENTS)
        )
    return banned, references, revision, texts.get(MATRIX.DOC, "")


def main():
    COMMENTS.self_test()
    DOCS.self_test()
    REVISIONS.self_test()
    dependency_self_test()

    manifests = cargo_manifest_texts()
    dependency_issues = dependency_findings(manifests=manifests)
    total, over_budget, smells, references, comment_dates = comment_findings()
    banned, doc_references, revision_docs, matrix_text = doc_findings(manifests)
    references.extend(doc_references)
    failed = False

    if over_budget:
        print("comment ratchet exceeded:\n" + "\n".join(over_budget), file=sys.stderr)
        failed = True
    else:
        print(f"comment ratchet passed: {total} ordinary comment lines within per-file budgets")
    if smells:
        print("\n".join(smells))
        print(f"comment smells: {len(smells)} candidate(s)")
        failed = True
    else:
        print("comment smells: 0 candidate(s)")
    if banned:
        print(
            f"doc cross-reference policy violated ({len(banned)} line(s)):",
            file=sys.stderr,
        )
        print("\n".join(banned), file=sys.stderr)
        failed = True
    else:
        print("doc cross-reference policy passed: 0 banned references in docs/")
    if revision_docs:
        print(
            f"doc revision-record policy violated ({len(revision_docs)} line(s)):",
            file=sys.stderr,
        )
        print("\n".join(revision_docs), file=sys.stderr)
        failed = True
    else:
        print("doc revision-record policy passed: 0 findings")
    if comment_dates:
        print("\n".join(comment_dates))
        print(f"comment date stamps: {len(comment_dates)} candidate(s)")
        failed = True
    else:
        print("comment date stamps: 0 candidate(s)")
    if references:
        print("doc reference check failed:\n  " + "\n  ".join(references), file=sys.stderr)
        failed = True
    else:
        print("doc reference check passed: links and sections resolve")
    if dependency_issues:
        print(
            f"dependency policy violated ({len(dependency_issues)} finding(s)):",
            file=sys.stderr,
        )
        print("\n".join(dependency_issues), file=sys.stderr)
        failed = True
    else:
        print("dependency policy passed: workspace deps inherited and no forbidden packages")

    try:
        matrix = MATRIX.parse_matrix(matrix_text)
        print(
            "compatibility matrix check passed: "
            f"{matrix['summary']['groups']} groups, {matrix['summary']['items']} rows"
        )
    except ValueError as exc:
        print(f"compatibility matrix check failed: {exc}", file=sys.stderr)
        failed = True

    for path in ("docs/adr", "tasks", "docs/architecture/ledger.md", ".agents/handoffs"):
        if (ROOT / path).exists():
            print(f"shadow context still present: {path}", file=sys.stderr)
            failed = True

    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
