"""Planted-flaw markers and the static-analysis baselines that point at them.

Every planted flaw carries a comment ``VULNERABLE (<exercise id>)`` on the line before the
code that a scanner reports. The baselines list those findings: bandit's own baseline
(security/bandit-baseline.json) and the expected semgrep findings
(security/semgrep-expected.json). A finding in a baseline without its marker is a finding
nobody has explained.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FIRST_LINE_WITH_A_LINE_BEFORE = 2
MARKER = re.compile(r"VULNERABLE \((?P<id>[a-z0-9-]+)\)")


@dataclass(frozen=True)
class Location:
    source: str  # which baseline listed it
    path: str  # relative to the repository root
    line: int  # 1-based line of the finding
    exercise: str | None  # the exercise ID the baseline names, if it names one


def marker_before(path: Path, line: int) -> str | None:
    """The exercise ID in a marker on the line before ``line`` (1-based), or None."""
    lines = path.read_text(encoding="utf-8").splitlines()
    if not FIRST_LINE_WITH_A_LINE_BEFORE <= line <= len(lines):
        return None
    match = MARKER.search(lines[line - 2])
    return match["id"] if match else None


def bandit_locations(baseline: Path) -> list[Location]:
    report: dict[str, Any] = json.loads(baseline.read_text(encoding="utf-8"))
    results: list[dict[str, Any]] = report["results"]
    return [Location("bandit", str(r["filename"]), int(r["line_number"]), None) for r in results]


def semgrep_locations(expected: Path) -> list[Location]:
    entries: list[dict[str, Any]] = json.loads(expected.read_text(encoding="utf-8"))
    return [Location("semgrep", str(e["path"]), int(e["line"]), str(e["id"])) for e in entries]


def unexplained(root: Path, locations: list[Location]) -> list[str]:
    """Each location without a matching marker, as a readable line."""
    problems: list[str] = []
    for loc in locations:
        path = root / loc.path
        if not path.is_file():
            problems.append(f"{loc.source}: {loc.path}:{loc.line}: file not found")
            continue
        found = marker_before(path, loc.line)
        if found is None:
            problems.append(f"{loc.source}: {loc.path}:{loc.line}: no VULNERABLE (<id>) marker")
        elif loc.exercise is not None and found != loc.exercise:
            problems.append(
                f"{loc.source}: {loc.path}:{loc.line}: marker names {found}, "
                f"the baseline names {loc.exercise}"
            )
    return problems
