#!/usr/bin/env python3
"""Doc cross-reference policy enforcement.

A doc in docs/ must be self-contained: every sentence stays true and complete
with all references removed. Readers reach facts through the repo-root indexes
and grep, not through pointer chains; a prose-to-prose pointer is an
unverified claim about another file's content and position, and it rots
silently when the target moves.

Allowed reference surfaces:
  - the document index section of docs/00-overview.md (pointers are its
    content)
  - mechanically verified objects from any doc: test names, code symbols and
    paths, reproduction commands, upstream source files
  - artifact entry points outside the docs tree: fuzz/README.md,
    configs/README.md, test READMEs, AGENTS.md
  - internal references inside the same doc ("see section 3") and external
    standards (RFC ... x.y)

Banned across docs/**/*.md (count must stay at zero):
  - markdown links and bare mentions of docs-tree documents and GLOSSARY.md
  - docs/ tree path mentions and bare doc shorthands (01a, 06 x.y, GLOSSARY)
  - "<doc basename> x.y" shorthand anchors
  - "> 关联" related-reading headers
  - local authority declarations ("唯一权威", "唯一事实源"); the authority
    map is declared once, in AGENTS.md
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
INDEX_DOC = DOCS / "00-overview.md"


def doc_basenames():
    return sorted((p.stem for p in DOCS.rglob("*.md")), key=len, reverse=True)


def is_docs_target(ref):
    """True when a .md reference resolves into the docs tree or GLOSSARY.md.

    Artifact entry points (fuzz/README.md, configs/README.md, test READMEs)
    and the repo-root policy doc AGENTS.md are mechanical pointers, not
    prose-to-prose references, and stay allowed.
    """
    ref = ref.strip()
    while ref.startswith("./") or ref.startswith("../"):
        ref = ref[3:] if ref.startswith("../") else ref[2:]
    if ref.startswith("docs/"):
        return True
    stem = ref.rsplit("/", 1)[-1].removesuffix(".md")
    return stem in set(doc_basenames()) | {"GLOSSARY"}


def ban_patterns():
    basenames = "|".join(re.escape(name) for name in doc_basenames())
    return [
        ("doc-shorthand", re.compile(r"\b(?:01a|GLOSSARY)\b")),
        ("shorthand-anchor", re.compile(r"\b06\s*§")),
        ("basename-anchor", re.compile(rf"\b(?:{basenames})\s*§")),
        ("related-header", re.compile(r"^>\s*关联")),
        ("authority-claim", re.compile(r"唯一权威|唯一事实源")),
        ("docs-tree-path", re.compile(r"docs/[A-Za-z0-9_-]")),
    ]

MD_LINK = re.compile(r"\]\(([^)]+\.md)\)")
MD_FILENAME = re.compile(r"[A-Za-z0-9_./-]+\.md\b")


def line_rules(line, patterns):
    rules = {name for name, rx in patterns if rx.search(line)}
    if any(is_docs_target(m.group(1)) for m in MD_LINK.finditer(line)):
        rules.add("md-link")
    if any(is_docs_target(m.group(0)) for m in MD_FILENAME.finditer(line)):
        rules.add("md-filename")
    return sorted(rules)


def whitelist_spans(path, lines):
    """Line-index spans excluded from the ban: the index section in INDEX_DOC."""
    if path.resolve() != INDEX_DOC.resolve():
        return []
    spans = []
    start = None
    for i, line in enumerate(lines):
        if start is None:
            if re.match(r"^## .*文档索引", line):
                start = i
        elif re.match(r"^## ", line):
            spans.append((start, i))
            start = None
    if start is not None:
        spans.append((start, len(lines)))
    return spans


def violations(path, patterns, spans):
    lines = path.read_text(encoding="utf-8").splitlines()
    found = []
    for i, line in enumerate(lines):
        if any(a <= i < b for a, b in spans):
            continue
        rules = line_rules(line, patterns)
        if rules:
            found.append((i + 1, rules, line.strip()))
    return found


def self_test():
    names = doc_basenames()
    assert "metrics" in names and "01a-protocol-details" in names
    patterns = ban_patterns()

    def rules_for(line):
        return line_rules(line, patterns)

    banned = [
        ("md-link", "验收判据见 [metrics.md](./metrics.md) §2"),
        ("md-link", "见 [../design/share-link-pqv.md](../design/share-link-pqv.md)"),
        ("md-filename", "线序不变量见 `docs/design/xtls-vision.md` §6.3"),
        ("md-filename", "预设指纹见 design/utls-support.md"),
        ("md-filename", "术语见 [GLOSSARY.md](../../GLOSSARY.md)"),
        ("docs-tree-path", "协议细节见 `docs/01a` §8.3"),
        ("doc-shorthand", "行为见 01a §5；术语见 GLOSSARY。"),
        ("shorthand-anchor", "差异登记见 06 §2"),
        ("basename-anchor", "缓存口径同 resource-contract §1.5"),
        ("related-header", "> 关联：fallback-demux.md、GLOSSARY"),
        ("authority-claim", "wire 细节的唯一权威是 01a §8"),
    ]
    for rule, line in banned:
        assert rule in rules_for(line), f"self-test: {rule} missed: {line}"

    allowed = [
        "内部口径见 §3 与 §5。",
        "varint（RFC 9000 §16）> 65535 拒绝。",
        "详见 RFC 8484 §4.1。",
        "复现：scripts/verify.sh --profile=fast",
        "入口：crates/xray-bin/tests/geo_real_assets.rs",
        "core 侧见 xray-core-src/proxy/proxy.go:636-654",
        "└── docs/",
        "target 清单与准入表见 `fuzz/README.md`。",
        "端口登记于 `crates/xray-bin/tests/common/README.md`。",
        "由 `AGENTS.md` 门禁共同承载。",
    ]
    for line in allowed:
        assert not rules_for(line), f"self-test: false positive: {line}"

    index_lines = ["# t", "## 1. x", "## 5. 文档索引", "| [a.md](a.md) |", "text", "## 6. y", "see 06 §2"]
    spans = whitelist_spans(INDEX_DOC, index_lines)
    assert spans == [(2, 5)], spans
    assert whitelist_spans(ROOT / "docs" / "02-architecture.md", index_lines) == []
    assert violations_text(
        ["## 5. 文档索引", "[a.md](a.md)"], [(0, 2)], patterns
    ) == []
    assert violations_text(
        ["## 5. 文档索引", "[metrics.md](./metrics.md)"],
        whitelist_spans(ROOT / "docs" / "02-architecture.md", ["## 5. 文档索引", "[metrics.md](./metrics.md)"]),
        patterns,
    ) == ["[metrics.md](./metrics.md)"]
    assert not violations_text(["## 5. 文档索引", "[a.md](a.md)", "唯一权威"], [(0, 3)], patterns)
    print("doc-refs self-test passed")


def violations_text(lines, spans, patterns):
    found = []
    for i, line in enumerate(lines):
        if any(a <= i < b for a, b in spans):
            continue
        if line_rules(line, patterns):
            found.append(line)
    return found


def main():
    if "--self-test" in sys.argv:
        self_test()
        return
    patterns = ban_patterns()
    bad = []
    for path in sorted(DOCS.rglob("*.md")):
        lines = path.read_text(encoding="utf-8").splitlines()
        spans = whitelist_spans(path, lines)
        bad.extend(
            f"{path.relative_to(ROOT)}:{lineno}: [{','.join(rules)}] {text}"
            for lineno, rules, text in violations(path, patterns, spans)
        )
    if bad:
        print(f"doc cross-reference policy violated ({len(bad)} line(s)):", file=sys.stderr)
        print("\n".join(bad), file=sys.stderr)
        sys.exit(1)
    print("doc cross-reference policy passed: 0 banned references in docs/")


if __name__ == "__main__":
    main()
