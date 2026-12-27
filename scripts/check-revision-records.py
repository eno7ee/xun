#!/usr/bin/env python3
"""Revision-record policy enforcement for docs and Rust comments.

The repository keeps current facts, not a diary: git history already records
when a change happened and who made it. A dated revision note or a revision
history section turns a current fact into a point-in-time snapshot and rots as
soon as nobody updates it. This checker rejects the structural forms of that
pattern in hand-written Markdown and in all Rust comments, while leaving
version identifiers, bare years, numbers and code data alone.

The rule table has one home because docs and comments must not drift apart.
Every hand-written Markdown file is scanned except vendored upstream trees.
Fenced code blocks are skipped so command examples may contain date
arguments. Rust comments and string literals are separated by the comment
parser in check-comment-ratchet.py; hash comments in scripts and TOML/YAML
files are scanned outside their string literals.
"""
import importlib.util
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent

REVISION_FILENAMES = {
    "changelog.md",
    "changes.md",
    "history.md",
    "revision.md",
    "revisions.md",
    "revision-history.md",
    "revision_history.md",
}

REVISION_HEADING = re.compile(
    r"^\s{0,3}(?:#{1,6}\s*|>\s*|\*\*|[-*]\s*)"
    r"(?:修订记录|修订历史|变更记录|变更历史|更新记录|更新日志|版本历史|文档版本|"
    r"changelog|change\s*log|revision\s*history|document\s*history|last\s+updated|"
    r"updated\s+on|created\s+on|revision\s+date)"
    r"(?=\s*(?:[:：*（(]|$))",
    re.IGNORECASE,
)

REVISION_METADATA = re.compile(
    r"^\s{0,3}(?:>\s*|[-*]\s*|\*\*)?"
    r"(?:创建日期|修订日期|修改日期|更新日期|最后更新|最近更新|更新于|修订于|截至|文档版本|版本)"
    r"\s*(?::|：|\*\*)",
)

REVISION_METADATA_EN = re.compile(
    r"^\s{0,3}(?:>\s*|[-*]\s*|\*\*)?"
    r"(?:last\s+updated|last\s+modified|updated\s+on|created\s+on|revision\s+date|document\s+version)"
    r"\s*(?::|：|\*\*)",
    re.IGNORECASE,
)

FRONTMATTER_DATE = re.compile(
    r"^\s*(?:date|updated|last[_-]?updated|last[_-]?modified|revision[_-]?date)\s*:",
    re.IGNORECASE,
)

YEAR = r"(?:19|20)\d{2}"
MONTH = r"(?:0?[1-9]|1[0-2])"
DAY = r"(?:0?[1-9]|[12]\d|3[01])"

CALENDAR_DATE = re.compile(rf"(?<!\d){YEAR}(?:[-/.]{MONTH}(?:[-/.]{DAY})?)(?!\d)")

CALENDAR_DATE_CN = re.compile(rf"(?<!\d){YEAR}\s*年\s*{MONTH}\s*月(?:\s*{DAY}\s*日)?")

MONTH_NAME = (
    r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?"
    r"|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"
)

CALENDAR_DATE_EN = re.compile(
    rf"(?i)(?:\b{MONTH_NAME}\.?\s+(?:{DAY}(?:st|nd|rd|th)?,?\s+)?{YEAR}\b"
    rf"|\b{DAY}(?:st|nd|rd|th)?\s+{MONTH_NAME}\.?,?\s+{YEAR}\b"
    rf"|(?<!\d){YEAR}\s+{MONTH_NAME}\b)"
)

STALE_PROSE = re.compile(
    rf"(?i)(?:as\s+of|since|until|removed\s+in|deprecated\s+in|added\s+in|"
    rf"updated\s+in|changed\s+in|introduced\s+in|replaced\s+in|released\s+in|"
    rf"available\s+since|verified\s+(?:in|on))"
    rf"\s*(?:{YEAR}(?:[-/.]{MONTH}(?:[-/.]{DAY})?)?\b|{MONTH_NAME}\s+{YEAR})"
)

FENCE = re.compile(r"^\s*(?:```|~~~)")

EXCLUDED_TREES = {"reality-src", "xray-core-src", "target", ".git"}

HASH_DIALECTS = {".py": "python", ".toml": "toml", ".yml": "yaml", ".yaml": "yaml"}


def excluded(path):
    return bool(EXCLUDED_TREES.intersection(path.relative_to(ROOT).parts))


def doc_targets():
    """Every hand-written Markdown file, excluding vendored upstream trees."""
    return sorted(
        path
        for path in ROOT.rglob("*.md")
        if path.is_file() and not excluded(path)
    )


def hash_targets():
    """Repo-owned source files whose comments use `#`."""
    paths = set()
    paths.update((ROOT / "scripts").rglob("*.py"))
    paths.update((ROOT / "scripts").rglob("*.sh"))
    paths.update((ROOT / ".githooks").glob("*"))
    paths.update((ROOT / ".github").rglob("*.yml"))
    paths.update((ROOT / ".github").rglob("*.yaml"))
    paths.update(ROOT.rglob("Cargo.toml"))
    paths.update((ROOT / ".cargo").glob("*.toml"))
    toolchain = ROOT / "rust-toolchain.toml"
    if toolchain.exists():
        paths.add(toolchain)
    return sorted(path for path in paths if path.is_file() and not excluded(path))


def hash_dialect(path):
    return HASH_DIALECTS.get(path.suffix, "shell")


def clean_comment_text(text):
    """Strip comment markers, keeping inline decorations such as `**`."""
    text = text.lstrip()
    while text.startswith(("/", "!")):
        text = text[1:].lstrip()
    text = re.sub(r"^\*+\s+", "", text)
    return text


def rules_for_line(line):
    rules = set()
    if REVISION_HEADING.search(line):
        rules.add("revision-heading")
    if REVISION_METADATA.search(line) or REVISION_METADATA_EN.search(line):
        rules.add("revision-metadata")
    if FRONTMATTER_DATE.search(line):
        rules.add("frontmatter-date")
    if (
        CALENDAR_DATE.search(line)
        or CALENDAR_DATE_CN.search(line)
        or CALENDAR_DATE_EN.search(line)
    ):
        rules.add("calendar-date")
    return sorted(rules)


def doc_violations(path, text):
    rel = path.relative_to(ROOT).as_posix()
    found = []
    if rel != "CHANGELOG.md" and path.name.lower() in REVISION_FILENAMES:
        found.append(f"{rel}: revision-record filename")
    in_code = False
    for line_number, line in enumerate(text.splitlines(), 1):
        if FENCE.match(line):
            in_code = not in_code
            continue
        if in_code:
            continue
        if rel == "CHANGELOG.md" and line_number == 1 and line == "# Changelog":
            continue
        rules = rules_for_line(line)
        if rules:
            found.append(f"{rel}:{line_number}: [{','.join(rules)}] {line.strip()}")
    return found


def comment_text_findings(rel, texts):
    found = []
    for line_number, parts in sorted(texts.items()):
        text = " ".join(clean_comment_text(part) for part in parts).strip()
        rules = rules_for_line(text)
        if rules:
            found.append(f"{rel}:{line_number}: [{','.join(rules)}] {text}")
    return found


def string_rules_for_line(line):
    rules = {rule for rule in rules_for_line(line) if rule != "frontmatter-date"}
    if STALE_PROSE.search(line):
        rules.add("stale-prose")
    return sorted(rules)


def string_text_findings(rel, texts):
    found = []
    for line_number, parts in sorted(texts.items()):
        text = " ".join(parts).strip()
        rules = string_rules_for_line(text)
        if rules:
            found.append(f"{rel}:{line_number}: [{','.join(rules)}] {text}")
    return found


def load_comment_module():
    spec = importlib.util.spec_from_file_location(
        "comment_ratchet", ROOT / "scripts" / "check-comment-ratchet.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rust_findings(rel, comments_text, strings):
    found = comment_text_findings(rel, comments_text)
    found.extend(string_text_findings(rel, strings))
    return found


def hash_findings_for(rel, text, dialect, comments):
    texts = comments.hash_comment_texts(text, dialect)
    return comment_text_findings(rel, texts)


def doc_findings():
    found = []
    for path in doc_targets():
        found.extend(doc_violations(path, path.read_text(encoding="utf-8")))
    return found


def comment_findings():
    """Rust comment and string findings from one parse per file."""
    comments = load_comment_module()
    found = []
    for path in sorted((ROOT / "crates").rglob("*.rs")):
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        _, comments_text, strings = comments.scan_comments(text)
        found.extend(rust_findings(rel, comments_text, strings))
    return found


def hash_findings():
    """Hash-comment findings in scripts, hooks, workflows and TOML."""
    comments = load_comment_module()
    found = []
    for path in hash_targets():
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        found.extend(hash_findings_for(rel, text, hash_dialect(path), comments))
    return found


def self_test():
    banned = [
        "## 修订记录",
        "**修订记录:**",
        "> 创建日期: 2026-01-11",
        "> 修订日期: 2026-10-10",
        "> 版本: 0.2.0",
        "Last updated: now",
        "- v0.2.0 (2026-10-10): initial",
        "2026年10月10日",
        "2026-10",
        "Oct 10, 2026",
        "December 2026",
        "date: 2026-12-09",
    ]
    for line in banned:
        if not rules_for_line(line):
            raise AssertionError(f"self-test missed banned form: {line}")
    if "revision-heading" not in rules_for_line("## 修订记录"):
        raise AssertionError("self-test did not classify a revision heading")
    if "revision-metadata" not in rules_for_line("> 修订日期: 2026-10-10"):
        raise AssertionError("self-test did not classify revision metadata")
    if "calendar-date" not in rules_for_line("- v0.2.0 (2026-10-10): initial"):
        raise AssertionError("self-test did not classify a calendar date")

    allowed = [
        "TLS 1.3",
        "RFC 8446 §4.1",
        "v26.11.9",
        "Safari 26.3",
        "2020",
        "2026 ms",
        "端口 2026",
        "0x11ec",
        "v26.10.17",
        "文档不记录日期、修订记录或版本历史。",
        "## 2. 依赖版本",
        "scripts/verify.sh --profile=fast",
    ]
    for line in allowed:
        rules = rules_for_line(line)
        if rules:
            raise AssertionError(f"self-test false positive: {line}: {rules}")

    if ROOT / "AGENTS.md" not in doc_targets():
        raise AssertionError("self-test root Markdown target missing")

    text = "```\n2026-10-10\n```\n2026-10-10\n"
    found = doc_violations(ROOT / "docs" / "self-test.md", text)
    if len(found) != 1 or "docs/self-test.md:4:" not in found[0]:
        raise AssertionError(f"self-test code-fence handling: {found}")

    if doc_violations(ROOT / "CHANGELOG.md", "# Changelog\n\n## 1.0.0"):
        raise AssertionError("root product changelog rejected")
    if not doc_violations(ROOT / "CHANGELOG.md", "# Changelog\n## 修订记录"):
        raise AssertionError("product changelog allowed a document revision log")
    found = doc_violations(ROOT / "docs" / "CHANGELOG.md", "")
    if "revision-record filename" not in found[0]:
        raise AssertionError("self-test missed a revision-record filename")

    comment = comment_text_findings(
        "crates/probe.rs",
        {
            3: ["/ replayed 2026-11-14"],
            4: ["/ **修订记录:**"],
            5: ["/ budget 2026 ms"],
        },
    )
    if len(comment) != 2 or "crates/probe.rs:3:" not in comment[0] or "crates/probe.rs:4:" not in comment[1]:
        raise AssertionError(f"self-test comment findings: {comment}")

    rust = rust_findings(
        "crates/probe.rs",
        {3: ["/ replayed 2026-11-14"], 6: ["/ budget 2026 ms"]},
        {4: ["replayed 2026-11-14"], 7: ["Safari 26.3"]},
    )
    if [item.split(":")[1] for item in rust] != ["3", "4"]:
        raise AssertionError(f"self-test rust findings: {rust}")

    comments = load_comment_module()
    hashed = hash_findings_for(
        "scripts/probe.py",
        '# note 2026-07\nvalue = "# 2026-08 updated in 2026"\n',
        "python",
        comments,
    )
    if len(hashed) != 1 or "scripts/probe.py:1:" not in hashed[0]:
        raise AssertionError(f"self-test hash findings: {hashed}")

    print("revision-record self-test passed")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return
    only_docs = "--docs" in sys.argv and "--comments" not in sys.argv
    only_comments = "--comments" in sys.argv and "--docs" not in sys.argv
    findings = []
    if not only_comments:
        findings.extend(doc_findings())
    if not only_docs:
        findings.extend(comment_findings())
        findings.extend(hash_findings())
    if findings:
        print(
            f"revision-record policy violated ({len(findings)} line(s)):",
            file=sys.stderr,
        )
        print("\n".join(findings), file=sys.stderr)
        sys.exit(1)
    print("revision-record policy passed: 0 findings")


if __name__ == "__main__":
    main()
