#!/usr/bin/env python3
"""Policy-as-code: every public function in the range's Python must be referenced by a test.

A public function (top-level `def name` where `name` does not start with `_`) in the source
set below must appear by name in at least one file under `tests/` — otherwise it shipped
without a test and CI fails. Deliberate exceptions (CLI `main()` entrypoints exercised only by
the gated E2E, etc.) live in `.testpolicy-allow` (one `module:function` or bare `function` per
line; `#` comments allowed).

Heuristic by design: a name reference is necessary-but-not-sufficient proof of a real test, but
it reliably catches the regression this guards — a NEW public function that arrived with no test
at all. See docs/plans/2026-07-18-testing-suite-design.md §5.

    python scripts/check_test_per_function.py        # exit 1 if any public function is untested
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
# Core Python packages + the committed attack generators (hyphenated filenames are fine here).
SRC_FILES = [
    *sorted((REPO / "range_tools").glob("*.py")),
    *sorted((REPO / "scripts").glob("*.py")),
    REPO / "provisioning" / "linux" / "attack" / "generate-killchain.py",
    REPO / "provisioning" / "windows" / "attack" / "generate-killchain-windows.py",
    REPO / "scenarios" / "ir-demo" / "generate_plants.py",
]
TESTS_DIR = REPO / "tests"
ALLOW = REPO / ".testpolicy-allow"
# The policy scripts themselves + __init__ don't require their own unit test.
SKIP_FILES = {"__init__.py", "check_test_per_function.py", "check_coverage_ratchet.py"}


def public_functions(py: Path) -> list[str]:
    tree = ast.parse(py.read_text(encoding="utf-8"))
    return [
        n.name
        for n in tree.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and not n.name.startswith("_")
    ]


def load_allow() -> set[str]:
    if not ALLOW.is_file():
        return set()
    out: set[str] = set()
    for line in ALLOW.read_text(encoding="utf-8").splitlines():
        item = line.split("#", 1)[0].strip()
        if item:
            out.add(item)
    return out


def main() -> int:
    allow = load_allow()
    test_text = "\n".join(
        p.read_text(encoding="utf-8") for p in sorted(TESTS_DIR.rglob("*.py"))
    )
    missing: list[str] = []
    for py in SRC_FILES:
        if not py.is_file() or py.name in SKIP_FILES:
            continue
        mod = py.stem
        for fn in public_functions(py):
            if fn in allow or f"{mod}:{fn}" in allow:
                continue
            if not re.search(rf"\b{re.escape(fn)}\b", test_text):
                missing.append(f"{py.relative_to(REPO)}::{fn}")
    if missing:
        sys.stderr.write(
            "TEST-PER-FUNCTION POLICY FAILED — public functions with no test reference:\n"
        )
        for m in missing:
            sys.stderr.write(f"  - {m}\n")
        sys.stderr.write(
            "\nAdd a unit test that references the function, "
            "or allowlist it in .testpolicy-allow (with a reason).\n"
        )
        return 1
    print("test-per-function OK: every public function is referenced by a test")
    return 0


if __name__ == "__main__":
    sys.exit(main())
