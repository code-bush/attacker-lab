"""Planted-flaw markers.

Every planted flaw carries a comment ``VULNERABLE (<exercise id>)`` on the line before the
code that a scanner reports. scripts/check_findings.py accepts a scanner finding only when
that marker is there, and tests/test_exploits.py pairs each marker's ID with an exploit.
"""

import re
from pathlib import Path

FIRST_LINE_WITH_A_LINE_BEFORE = 2
MARKER = re.compile(r"VULNERABLE \((?P<id>[a-z0-9-]+)\)")


def marker_before(path: Path, line: int) -> str | None:
    """The exercise ID in a marker on the line before ``line`` (1-based), or None."""
    lines = path.read_text(encoding="utf-8").splitlines()
    if not FIRST_LINE_WITH_A_LINE_BEFORE <= line <= len(lines):
        return None
    match = MARKER.search(lines[line - 2])
    return match["id"] if match else None


def marker_ids(path: Path) -> set[str]:
    """Every exercise ID marked anywhere in the file."""
    return {m["id"] for m in MARKER.finditer(path.read_text(encoding="utf-8"))}
