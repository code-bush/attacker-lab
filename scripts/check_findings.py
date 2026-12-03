"""Compare a semgrep or bandit JSON report with the planted findings the lab expects.

    python3 -m scripts.check_findings semgrep <semgrep.json> security/expected
    python3 -m scripts.check_findings bandit  <bandit.json>  security/expected

Run it from the repository root: reported paths are read relative to it.

The expected findings live in one file per exercise, security/expected/<id>.json, so that
planting or fixing one exercise touches only its own file:

    {"semgrep": [{"rule": ..., "path": ...}], "bandit": [{"rule": ..., "path": ...}]}

The exercise ID is the file name. Each finding names the rule (a semgrep rule ID, or a
bandit test ID such as B324) and the file; no line numbers, so code may move. An exercise
whose flaw no scanner reports has no file, and a fix deletes its exercise's file. With
every fix applied there is no file left, and no directory: then no finding is expected.

A reported finding counts only if the line just before it carries a planted-flaw marker,
``VULNERABLE (<id>)``. Its key is then (rule, path, id); without a marker it is
unexpected. The keys reported and the keys expected must match as multisets: a finding
nobody planted fails, and so does a planted finding the scanner no longer reports.

semgrep prefixes rule IDs with the directory the rules were loaded from, so a reported
semgrep rule matches an expected one when it equals it or ends with "." plus it.

Exit 0 on a match. Exit 1 on any unexpected or missing finding, a scanner error, or a
report that scanned nothing. Exit 2 on bad arguments or unreadable input.
"""

import json
import logging
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, cast

from scripts.markers import marker_before

LOG = logging.getLogger("check_findings")
EXIT_OK = 0
EXIT_MISMATCH = 1
EXIT_USAGE = 2
TOOLS = ("semgrep", "bandit")
FINDING_KEYS = frozenset({"rule", "path"})
EXERCISE_ID = re.compile(r"a\d{2}(?:-[a-z0-9]+)+")
ARGC = 4

type Reported = tuple[str, str, int]  # rule, path, line
type Key = tuple[str, str, str]  # rule, path, exercise id


class InputError(Exception):
    pass


def load_json(path: Path) -> object:
    try:
        data: object = json.loads(path.read_text(encoding="utf-8"))
        return data
    except (OSError, ValueError) as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc


def one_line(value: object, limit: int = 300) -> str:
    return " ".join(str(value).split())[:limit]


def findings_in(exercise: str, tool: str, data: object) -> list[Key]:
    """The expected findings for one tool in one exercise's file."""
    tools = cast("dict[str, object]", data) if isinstance(data, dict) else {}
    if frozenset(tools) != frozenset(TOOLS):
        raise InputError(f"{exercise}: the file must be an object with exactly {list(TOOLS)}")
    entries = tools[tool]
    if not isinstance(entries, list):
        raise InputError(f"{exercise}: {tool} must be a JSON list")
    keys: list[Key] = []
    for entry in cast("list[object]", entries):
        item = cast("dict[str, object]", entry) if isinstance(entry, dict) else None
        rule = item.get("rule") if item is not None else None
        path = item.get("path") if item is not None else None
        if (
            item is None
            or frozenset(item) != FINDING_KEYS
            or not isinstance(rule, str)
            or not isinstance(path, str)
        ):
            raise InputError(
                f"{exercise}: each {tool} finding needs exactly {sorted(FINDING_KEYS)}, both"
                f" strings, got {entry!r}"
            )
        keys.append((rule, path, exercise))
    return keys


def expected_keys(directory: Path, tool: str) -> list[Key]:
    """Every exercise's expected findings for the tool, from <directory>/<id>.json.

    No directory at all means no expected findings: git keeps no empty directory, so once
    every fix has deleted its file (the `fixed` branch), the directory is gone."""
    if not directory.exists():
        LOG.info("%s does not exist: no findings are expected", directory)
        return []
    if not directory.is_dir():
        raise InputError(f"{directory} is not a directory")
    keys: list[Key] = []
    for path in sorted(directory.iterdir()):
        exercise = path.stem
        if path.suffix != ".json" or not EXERCISE_ID.fullmatch(exercise):
            raise InputError(f"{path.name} is not <exercise id>.json")
        keys += findings_in(exercise, tool, load_json(path))
    return keys


def semgrep_findings(report: dict[str, Any]) -> tuple[list[Reported], list[str]]:
    problems: list[str] = []
    errors: list[dict[str, Any]] = report.get("errors") or []
    for error in errors:
        if error.get("level") == "warn":
            LOG.warning("semgrep warning: %s", one_line(error.get("message", "")))
        else:
            problems.append(f"semgrep error: {one_line(error.get('message', error))}")
    paths: dict[str, Any] = report.get("paths") or {}
    if not paths.get("scanned"):
        problems.append("semgrep scanned no files")
    results: list[dict[str, Any]] = report["results"]
    found = [(str(r["check_id"]), str(r["path"]), int(r["start"]["line"])) for r in results]
    return found, problems


def bandit_findings(report: dict[str, Any]) -> tuple[list[Reported], list[str]]:
    errors: list[dict[str, Any]] = report.get("errors") or []
    problems = [
        f"bandit error: {one_line(error.get('filename', ''))}: {one_line(error.get('reason', ''))}"
        for error in errors
    ]
    metrics: dict[str, Any] = report.get("metrics") or {}
    if not set(metrics) - {"_totals"}:
        problems.append("bandit scanned no files")
    results: list[dict[str, Any]] = report["results"]
    found = [(str(r["test_id"]), str(r["filename"]), int(r["line_number"])) for r in results]
    return found, problems


def reported_findings(tool: str, data: object) -> tuple[list[Reported], list[str]]:
    """The findings in a report, and the problems that make the report untrustworthy."""
    if not isinstance(data, dict) or "results" not in data:
        raise InputError(f"not a {tool} JSON report: no results")
    report = cast("dict[str, Any]", data)
    return semgrep_findings(report) if tool == "semgrep" else bandit_findings(report)


def marker_for(root: Path, path: str, line: int) -> str | None:
    """The exercise ID in the marker on the line before ``line`` of ``path``, if any.
    Only files inside root are read."""
    resolved = (root / path).resolve()
    if not resolved.is_relative_to(root.resolve()) or not resolved.is_file():
        return None
    return marker_before(resolved, line)


def rule_matches(reported: str, expected: str) -> bool:
    return reported == expected or reported.endswith("." + expected)


def compare(
    root: Path, reported: list[Reported], expected: list[Key]
) -> tuple[list[str], list[Key]]:
    """(why each unexplained finding fails, expected keys not reported). Duplicates count."""
    missing = Counter(expected)
    unexpected: list[str] = []
    for rule, path, line in reported:
        exercise = marker_for(root, path, line)
        if exercise is None:
            unexpected.append(
                f"unexpected finding {rule} at {path}:{line}: no VULNERABLE (<id>) marker on"
                " the line before it. Fix it, or if it is a planted flaw, mark it and list it"
            )
            continue
        match = next(
            (
                k
                for k in missing
                if missing[k] > 0 and k[1] == path and k[2] == exercise and rule_matches(rule, k[0])
            ),
            None,
        )
        if match is None:
            unexpected.append(
                f"unexpected finding {rule} at {path}:{line} (marker {exercise}): no expected"
                f" entry for rule, path and id {exercise} is left to match it"
            )
        else:
            missing[match] -= 1
    return unexpected, sorted(missing.elements())


def main(argv: list[str], root: Path | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    if len(argv) != ARGC or argv[1] not in TOOLS:
        LOG.error(
            "usage: python3 -m scripts.check_findings {semgrep|bandit} <report> <expected dir>"
        )
        return EXIT_USAGE
    tool = argv[1]
    try:
        reported, problems = reported_findings(tool, load_json(Path(argv[2])))
        expected = expected_keys(Path(argv[3]), tool)
    except InputError as exc:
        LOG.error("%s", exc)
        return EXIT_USAGE
    unexpected, missing = compare(root or Path.cwd(), reported, expected)
    problems += unexpected
    problems += [
        f"expected finding {rule} in {path} (marker {exercise}) was not reported"
        for rule, path, exercise in missing
    ]
    for problem in problems:
        LOG.error("%s", problem)
    if problems:
        return EXIT_MISMATCH
    LOG.info("%s: %d finding(s), all expected", tool, len(reported))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv))
