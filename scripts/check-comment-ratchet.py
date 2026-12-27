#!/usr/bin/env python3
"""Comment policy enforcement for agent-readable source code.

Exempt from the ordinary-comment budget because their truth is mechanically
coupled to the code:

  - rustdoc (///, //!, /** */, /*! */) -- checked by the compiler and -D warnings
  - // SAFETY: plus its consecutive continuation lines -- checked by undocumented_unsafe_blocks

Tool directives and byte/wire layout labels remain allowed content only when
mechanically bound (commands or golden tests), but the scanner does not
exempt them: they count as ordinary comments and participate in --smells.

Everything else is debt. In particular, a comment that justifies a workaround,
claims an intent the code does not enforce, or marks something as known and
acceptable is forbidden: it makes an agent stop asking whether the code should
be fixed. Put rationale in tests (falsifiable) or git history; put workarounds
in #[ignore] tests named workaround_<problem>.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / "scripts" / "comment-budget.json"
RAW_PREFIX = re.compile(r'r(#*)"')
MARKER = re.compile(r'''/[/*]|r(?=["#])|["']''')
BLOCK_MARKER = re.compile(r"/\*|\*/")
STRING_MARKER = re.compile(r'\\.|"', re.DOTALL)


def raw_string_bounds(source, start):
    prefix = RAW_PREFIX.match(source, start)
    if prefix is None:
        return None
    content_start = prefix.end()
    closing = '"' + prefix.group(1)
    end = source.find(closing, content_start)
    if end < 0:
        return content_start, len(source), len(source)
    return content_start, end, end + len(closing)


def record_text(target, source, start, end, start_line):
    for offset, part in enumerate(source[start:end].split("\n")):
        target.setdefault(start_line + offset, []).append(part)


def char_literal_end(source, start):
    cursor = start + 1
    if cursor >= len(source) or source[cursor] in "\r\n":
        return None
    if source[cursor] == "\\":
        cursor += 2
    else:
        cursor += 1
    while cursor < len(source) and source[cursor] == "u" and cursor + 1 < len(source) and source[cursor + 1] == "{":
        close = source.find("}", cursor + 2)
        if close < 0:
            return None
        cursor = close + 1
    return cursor + 1 if cursor < len(source) and source[cursor] == "'" else None


def scan_comments(source):
    """Return ordinary comment lines, comment text and string text by line."""
    lines = set()
    line_comments = set()
    safety_starts = set()
    texts = {}
    strings = {}
    cursor = 0
    line = 1

    while marker := MARKER.search(source, cursor):
        line += source.count("\n", cursor, marker.start())
        cursor = marker.start()
        char = source[cursor]
        if source.startswith("//", cursor):
            end = source.find("\n", cursor)
            if end < 0:
                end = len(source)
            token = source[cursor:end]
            doc = token.startswith("///") and not token.startswith("////") or token.startswith("//!")
            safety = re.match(r"//\s*SAFETY\s*:", token) is not None
            if not doc and not safety:
                lines.add(line)
            if not doc:
                line_comments.add(line)
            if safety:
                safety_starts.add(line)
            texts.setdefault(line, []).append(token[2:])
            cursor = end
            continue
        if source.startswith("/*", cursor):
            doc = source.startswith("/*!", cursor) or (
                source.startswith("/**", cursor) and not source.startswith("/***", cursor)
            )
            depth = 1
            block_start = cursor
            start_line = line
            for delimiter in BLOCK_MARKER.finditer(source, cursor + 2):
                depth += 1 if delimiter[0] == "/*" else -1
                if not depth:
                    cursor = delimiter.end()
                    break
            else:
                cursor = len(source)
            line += source.count("\n", block_start, cursor)
            record_text(texts, source, block_start, cursor, start_line)
            if not doc:
                lines.update(range(start_line, line + 1))
            continue
        if char == "r":
            bounds = raw_string_bounds(source, cursor)
            if bounds is not None:
                content_start, content_end, cursor_end = bounds
                record_text(strings, source, content_start, content_end, line)
                line += source.count("\n", cursor, cursor_end)
                cursor = cursor_end
                continue
        if char == '"':
            string_start = cursor + 1
            string_end = next(
                (m.start() for m in STRING_MARKER.finditer(source, string_start) if m[0] == '"'),
                len(source),
            )
            record_text(strings, source, string_start, string_end, line)
            line += source.count("\n", string_start, string_end)
            cursor = string_end + 1
            continue
        if char == "'":
            end = char_literal_end(source, cursor)
            if end is not None:
                cursor = end
                continue
        cursor += 1

    for start in safety_starts:
        next_line = start + 1
        while next_line in line_comments:
            lines.discard(next_line)
            next_line += 1
    return lines, texts, strings


def ordinary_comment_lines(source):
    return scan_comments(source)[0]


def comment_texts(source):
    return scan_comments(source)[1]


def string_texts(source):
    return scan_comments(source)[2]


def hash_comment_texts(source, dialect):
    """Return comment text by line for hash-comment source files.

    Python and TOML end a comment at any unquoted `#`; shell and YAML keep
    `#` inside a word, so only a word-initial `#` opens a comment there.
    Multiline strings in Python and TOML are skipped so their content never
    becomes comment text.
    """
    texts = {}
    triple = None
    for line_number, line in enumerate(source.splitlines(), 1):
        cursor = 0
        while cursor < len(line):
            if triple is not None:
                close = line.find(triple, cursor)
                if close < 0:
                    break
                cursor = close + len(triple)
                triple = None
                continue
            if dialect in ("python", "toml") and line.startswith(('"""', "'''"), cursor):
                triple = line[cursor:cursor + 3]
                cursor += 3
                continue
            char = line[cursor]
            if char in ("'", '"'):
                quote = char
                cursor += 1
                while cursor < len(line):
                    if line[cursor] == "\\" and quote == '"':
                        cursor += 2
                        continue
                    if line[cursor] == quote:
                        cursor += 1
                        break
                    cursor += 1
                continue
            if char == "`" and dialect == "shell":
                end = line.find("`", cursor + 1)
                cursor = len(line) if end < 0 else end + 1
                continue
            if char == "#" and (
                dialect in ("python", "toml")
                or cursor == 0
                or line[cursor - 1] in " \t;|&("
            ):
                texts.setdefault(line_number, []).append(line[cursor:])
                break
            cursor += 1
    return texts


def scan():
    return {
        path.relative_to(ROOT).as_posix(): len(ordinary_comment_lines(path.read_text(encoding="utf-8")))
        for path in sorted((ROOT / "crates").rglob("*.rs"))
    }


def budget_violations(current, budget):
    findings = []
    for path, count in sorted(current.items()):
        limit = budget.get(path)
        if count and limit is None:
            findings.append(
                f"  {path}: {count} ordinary comment lines, new file has no budget (limit 0)"
            )
        elif count > (limit or 0):
            findings.append(
                f"  {path}: {count} ordinary comment lines, budget {limit or 0}"
            )
    return findings


def smell_findings_for_comments(rel, comment_lines, comment_text):
    found = []
    for line_number in sorted(comment_lines):
        text = " ".join(comment_text.get(line_number, [])).strip()
        for category, pattern in SMELL_PATTERNS.items():
            if re.search(pattern, text, re.IGNORECASE):
                found.append((rel, line_number, category, text))
    return found


def self_test():
    boundaries = 'br##"a"#\n//b"##; "c\\"//d"; /* outer\n/* nested */ end */\n// last'
    expected = (
        {2, 3, 4},
        {2: ["/* outer"], 3: ["/* nested */ end */"], 4: [" last"]},
        {1: ['a"#'], 2: ["//b", 'c\\"//d']},
    )
    if scan_comments(boundaries) != expected:
        raise AssertionError("scanner lost token text or line numbers at literal boundaries")

    sample = '''
let url = "https://example.test//path";
let raw = r###"// not a comment"###;
let apostrophe = '\\'';
// counted
/// rustdoc
//! module docs
// SAFETY: preserved reason
// continuation stays in the safety block
/* ordinary
   nested /* block */ comment */
'''
    expected = {5, 10, 11}
    actual = ordinary_comment_lines(sample)
    if actual != expected:
        raise AssertionError(f"scanner self-test expected {expected}, got {actual}")
    flattened = " ".join(part for parts in comment_texts(sample).values() for part in parts)
    for token in ("counted", "rustdoc", "module docs", "SAFETY", "ordinary", "nested"):
        if token not in flattened:
            raise AssertionError(f"comment text self-test missed {token}")
    if "not a comment" in flattened or "example.test" in flattened:
        raise AssertionError("comment text self-test scanned a string literal")
    flattened_strings = " ".join(part for parts in string_texts(sample).values() for part in parts)
    if "not a comment" not in flattened_strings or "example.test" not in flattened_strings:
        raise AssertionError("string text self-test missed a string literal")

    shell_sample = (
        '#!/usr/bin/env bash\n'
        'secret="2026-10-10" # no date here\n'
        'value=${PATH#/usr}\n'
        '# 修订记录\n'
        '# replayed 2026-07\n'
    )
    shell_texts = " ".join(
        part for parts in hash_comment_texts(shell_sample, "shell").values() for part in parts
    )
    if "修订记录" not in shell_texts or "2026-07" not in shell_texts:
        raise AssertionError("hash comment self-test missed a shell comment")
    if "2026-10-10" in shell_texts or "PATH" in shell_texts:
        raise AssertionError("hash comment self-test scanned a string or parameter expansion")

    python_sample = (
        '"""docstring with 2026-08\n'
        'still docstring"""\n'
        'x = "# not a comment"\n'
        '# code note 2026-07\n'
    )
    python_texts = " ".join(
        part for parts in hash_comment_texts(python_sample, "python").values() for part in parts
    )
    if "2026-07" not in python_texts or "2026-08" in python_texts or "docstring" in python_texts or "not a comment" in python_texts:
        raise AssertionError("hash comment self-test mishandled a Python string")

    yaml_sample = (
        "url: http://example.test#frag\n"
        "note: 2026-07  # trailing 2026-07\n"
    )
    yaml_texts = " ".join(
        part for parts in hash_comment_texts(yaml_sample, "yaml").values() for part in parts
    )
    if "trailing 2026-07" not in yaml_texts or "example.test" in yaml_texts:
        raise AssertionError("hash comment self-test mishandled a YAML word")

    classification = (
        "/// rustdoc\n"
        "//! module docs\n"
        "// SAFETY: invariant\n"
        "// continuation of safety\n"
        "fn placeholder() {}\n"
        "// rustfmt::skip\n"
        "fn other() {}\n"
        "// golden byte offset 16\n"
        "fn third() {}\n"
        "//// four slashes is ordinary\n"
    )
    if ordinary_comment_lines(classification) != {6, 8, 10}:
        raise AssertionError("exemption classification self-test drifted")
    if ordinary_comment_lines("/** doc */\n/*! module */\n/* ordinary */\n") != {3}:
        raise AssertionError("block comment classification self-test drifted")
    smell_source = (
        'let todo = "TODO"; // ordinary note\n'
        "// TODO fix\n"
        "/// TODO rustdoc\n"
        "// SAFETY: TODO invariant\n"
        "// continuation TODO\n"
    )
    smell_lines, smell_texts, _ = scan_comments(smell_source)
    findings = smell_findings_for_comments("crates/probe.rs", smell_lines, smell_texts)
    if [(line, category) for _, line, category, _ in findings] != [(2, "todo")]:
        raise AssertionError(f"smell self-test scanned non-comment text: {findings}")

    violations = budget_violations(
        {"crates/existing.rs": 3, "crates/new.rs": 1, "crates/ok.rs": 2},
        {"crates/existing.rs": 2, "crates/ok.rs": 2},
    )
    if violations != [
        "  crates/existing.rs: 3 ordinary comment lines, budget 2",
        "  crates/new.rs: 1 ordinary comment lines, new file has no budget (limit 0)",
    ]:
        raise AssertionError(f"budget self-test missed new or over-budget files: {violations}")

    print("comment scanner self-test passed")


def write_baseline(current, initial=False):
    if initial:
        if BASELINE.exists():
            raise SystemExit(f"refusing to overwrite existing {BASELINE.relative_to(ROOT)}")
        budget = current
    else:
        if not BASELINE.exists():
            raise SystemExit("comment budget is missing; initialize it with --init after review")
        previous = json.loads(BASELINE.read_text(encoding="utf-8"))
        budget = previous.get("files", {})
        violations = budget_violations(current, budget)
        if violations:
            raise SystemExit(
                "refusing to raise comment budgets:\n" + "\n".join(violations)
            )
        budget = {path: min(count, budget.get(path, 0)) for path, count in current.items()}
    BASELINE.write_text(json.dumps({"files": budget}, indent=2) + "\n", encoding="utf-8")
    print(f"updated {BASELINE.relative_to(ROOT)}")


def check(current):
    if not BASELINE.exists():
        raise SystemExit("comment budget is missing; initialize it with --init after review")
    budget = json.loads(BASELINE.read_text(encoding="utf-8")).get("files", {})
    violations = budget_violations(current, budget)
    if violations:
        raise SystemExit("comment ratchet exceeded:\n" + "\n".join(violations))
    total = sum(current.values())
    print(f"comment ratchet passed: {total} ordinary comment lines within per-file budgets")


SMELL_PATTERNS = {
    "temporary": r"\b(?:for now|temporarily|temporary fix|workaround|hack|quick fix)\b",
    "known-limitation": r"\b(?:known (?:issue|limitation)|limitation)\b",
    "legitimacy": r"\b(?:acceptable|good enough|reasonable|fine|okay)\b",
    "intent-claim": r"\b(?:intentionally|by design|deliberately)\b",
    "assumption": r"\b(?:we assume|assume that|assumed to be)\b",
    "upstream-appeal": r"\b(?:upstream does|upstream uses|core does|mirror(?:s|ing)? upstream)\b",
    "bypass": r"\b(?:skip(?:ping|ped)? (?:the )?(?:check|verification)|bypass(?:ing|ed)?)\b",
    "todo": r"\b(?:TODO|FIXME|XXX)\b",
}


def smells():
    """Report comments whose wording suppresses an agent's own scrutiny.

    Any candidate fails the gate: the policy requires the count to stay zero.
    """
    found = []
    for path in sorted((ROOT / "crates").rglob("*.rs")):
        source = path.read_text(encoding="utf-8")
        comment_lines, comment_text, _ = scan_comments(source)
        found.extend(
            smell_findings_for_comments(
                path.relative_to(ROOT).as_posix(), comment_lines, comment_text
            )
        )
    for path, n, category, text in found:
        print(f"{path}:{n}: {category}: {text}")
    print(f"comment smells: {len(found)} candidate(s)")
    return found


def main():
    if "--self-test" in sys.argv:
        self_test()
        return
    if "--smells" in sys.argv:
        raise SystemExit(1 if smells() else 0)
    current = scan()
    if "--init" in sys.argv:
        write_baseline(current, initial=True)
    elif "--ratchet" in sys.argv:
        write_baseline(current)
    else:
        check(current)


if __name__ == "__main__":
    main()
