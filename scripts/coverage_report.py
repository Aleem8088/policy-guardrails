#!/usr/bin/env python3
"""Print a short summary of `opa test --coverage` JSON output.

Usage: coverage_report.py out/coverage.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def summarize(report: dict) -> list[str]:
    lines = [f"Rego coverage: {report.get('coverage', 0):.2f}%"]
    for name, info in sorted(report.get("files", {}).items()):
        if name.endswith("_test.rego"):
            continue
        uncovered = [f"{r['start']['row']}-{r['end']['row']}" for r in info.get("not_covered", [])]
        suffix = f"  uncovered lines: {', '.join(uncovered)}" if uncovered else ""
        lines.append(f"  {Path(name).as_posix():<45} {info.get('coverage', 0):6.2f}%{suffix}")
    return lines


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    report = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    print("\n".join(summarize(report)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
