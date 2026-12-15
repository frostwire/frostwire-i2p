#!/usr/bin/env python3
"""Fails when a public item has no doc comment with a code example.

Usage: check_doc_examples.py FILE... [--modules FILE...]

The files are those of the supported API; the other modules are `#[doc(hidden)]` and only public for
the tests.

The rule of this repository is that every public function, method, struct, enum, trait and type
alias reads like a manual page: a description and a runnable example (a fenced code block, which
`cargo test --doc` compiles and runs). `missing_docs` already forces a doc comment; this checks the
example. Enum variants and struct fields are documented by `missing_docs` and need no example of
their own. Items marked `#[doc(hidden)]` and crate-private items (`pub(crate)`) are skipped. Exit status 1 lists the offenders.
"""
import re
import sys
from pathlib import Path

ITEM = re.compile(
    r"^\s*pub\s+(?:const\s+|async\s+|unsafe\s+)*(fn|struct|enum|trait|type)\s+(\w+)"
)


def doc_block_above(lines, index):
    """The doc-comment text directly above lines[index], skipping attributes."""
    i = index - 1
    while i >= 0 and lines[i].strip().startswith("#["):
        i -= 1
    block = []
    while i >= 0 and lines[i].strip().startswith("///"):
        block.append(lines[i].strip()[3:])
        i -= 1
    return "\n".join(reversed(block))


def offenders(path):
    """Yields (line number, kind, name) of public items without a doc example."""
    lines = path.read_text().split("\n")
    for index, line in enumerate(lines):
        match = ITEM.match(line)
        if not match:
            continue
        if any("doc(hidden)" in lines[j] for j in range(max(0, index - 4), index)):
            continue
        doc = doc_block_above(lines, index)
        if "```" not in doc:
            yield index + 1, match.group(1), match.group(2)


def module_has_example(path):
    """Whether the module's own docs (`//!` lines) contain a code example."""
    return any(line.startswith("//! ```") for line in path.read_text().split("\n"))


def main(argv=None):
    """Entry point; returns the process exit status."""
    argv = sys.argv[1:] if argv is None else argv
    # Files before `--modules` are checked item by item, those after it for module docs.
    split = argv.index("--modules") if "--modules" in argv else len(argv)
    bad = [(p, *o) for p in map(Path, argv[:split]) for o in offenders(p)]
    bad += [(p, 1, "module", p) for p in map(Path, argv[split + 1 :]) if not module_has_example(p)]
    for path, line, kind, name in bad:
        print(f"{path}:{line}: public {kind} `{name}` has no code example in its docs")
    if bad:
        print(f"\n{len(bad)} public item(s) without a documented example.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
