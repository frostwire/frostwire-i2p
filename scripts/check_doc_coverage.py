#!/usr/bin/env python3
"""Fails unless every public item has documentation.

Usage: check_doc_coverage.py FILE, the JSON that rustdoc --show-coverage writes.
"""
import json
import sys
from pathlib import Path


def main():
    files = json.loads(Path(sys.argv[1]).read_text())
    total = sum(f["total"] for f in files.values())
    documented = sum(f["with_docs"] for f in files.values())
    for name, f in sorted(files.items()):
        if f["with_docs"] < f["total"]:
            print(f"{name}: {f['total'] - f['with_docs']} public items without documentation")
    print(f"documented: {documented} of {total} public items")
    return 0 if total and documented == total else 1


if __name__ == "__main__":
    sys.exit(main())
