"""Compare a semgrep JSON report with the findings the lab expects.

    python3 scripts/check_semgrep.py <semgrep.json> <expected.json>

expected.json is a list of planted findings, each with:
    id    the exercise it belongs to, e.g. "a05-sqli"
    rule  the semgrep rule ID, e.g. "python.flask.security.xss.audit.template-unescaped-with-safe"
    path  the file, relative to the repository root
    line  the line semgrep reports

Exit 0 when the report and the list match exactly. Exit 1 on any finding not in the list,
any listed finding semgrep did not report, a semgrep error, or a report that scanned
nothing. Exit 2 on bad arguments or unreadable input.

semgrep prefixes rule IDs with the directory the rules were loaded from, so a reported
rule matches an expected one when it equals it or ends with "." plus it.
"""

import json
import logging
import sys
from collections import Counter
from pathlib import Path
from typing import Any, cast

LOG = logging.getLogger("check_semgrep")
EXIT_OK = 0
EXIT_MISMATCH = 1
EXIT_USAGE = 2
EXPECTED_KEYS = frozenset({"id", "rule", "path", "line"})
ARGC = 3

type Finding = tuple[str, str, int]  # rule, path, line


class InputError(Exception):
    pass


def load_json(path: Path) -> object:
    try:
        data: object = json.loads(path.read_text(encoding="utf-8"))
        return data
    except (OSError, ValueError) as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc


def expected_findings(data: object) -> list[Finding]:
    if not isinstance(data, list):
        raise InputError("the expected findings must be a JSON list")
    findings: list[Finding] = []
    for entry in cast("list[object]", data):
        if not isinstance(entry, dict):
            raise InputError(f"each expected finding must be an object, got {entry!r}")
        item = cast("dict[str, object]", entry)
        rule, path, line, exercise = (
            item.get("rule"),
            item.get("path"),
            item.get("line"),
            item.get("id"),
        )
        if (
            frozenset(item) != EXPECTED_KEYS
            or not isinstance(rule, str)
            or not isinstance(path, str)
            or not isinstance(exercise, str)
            or not isinstance(line, int)
        ):
            raise InputError(
                f"each expected finding needs exactly {sorted(EXPECTED_KEYS)} "
                f"(line an integer, the rest strings), got {item!r}"
            )
        findings.append((rule, path, line))
    return findings


def one_line(value: object, limit: int = 300) -> str:
    return " ".join(str(value).split())[:limit]


def reported_findings(data: object) -> tuple[list[Finding], list[str]]:
    """The findings in a semgrep JSON report, and the problems that make it untrustworthy."""
    if not isinstance(data, dict) or "results" not in data:
        raise InputError("not a semgrep JSON report: no results")
    report = cast("dict[str, Any]", data)
    problems: list[str] = []
    errors: list[dict[str, Any]] = report.get("errors") or []
    for error in errors:
        if error.get("level") == "warn":
            LOG.warning("semgrep warning: %s", one_line(error.get("message", "")))
        else:
            problems.append(f"semgrep error: {one_line(error.get('message', error))}")
    paths: dict[str, Any] = report.get("paths") or {}
    scanned: list[str] = paths.get("scanned") or []
    if not scanned:
        problems.append("semgrep scanned no files")
    results: list[dict[str, Any]] = report["results"]
    findings = [(str(r["check_id"]), str(r["path"]), int(r["start"]["line"])) for r in results]
    return findings, problems


def rule_matches(reported: str, expected: str) -> bool:
    return reported == expected or reported.endswith("." + expected)


def compare(
    reported: list[Finding], expected: list[Finding]
) -> tuple[list[Finding], list[Finding]]:
    """(reported but not expected, expected but not reported). Duplicates count."""
    missing = Counter(expected)
    unexpected: list[Finding] = []
    for rule, path, line in reported:
        match = next(
            (
                e
                for e in missing
                if missing[e] > 0 and e[1] == path and e[2] == line and rule_matches(rule, e[0])
            ),
            None,
        )
        if match is None:
            unexpected.append((rule, path, line))
        else:
            missing[match] -= 1
    return unexpected, sorted(missing.elements())


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    if len(argv) != ARGC:
        LOG.error("usage: check_semgrep.py <semgrep.json> <expected.json>")
        return EXIT_USAGE
    try:
        reported, problems = reported_findings(load_json(Path(argv[1])))
        expected = expected_findings(load_json(Path(argv[2])))
    except InputError as exc:
        LOG.error("%s", exc)
        return EXIT_USAGE
    unexpected, missing = compare(reported, expected)
    for rule, path, line in unexpected:
        problems.append(
            f"unexpected finding {rule} at {path}:{line}: fix it, or if it is a planted flaw, "
            "add it to security/semgrep-expected.json with its exercise ID and marker"
        )
    for rule, path, line in missing:
        problems.append(f"expected finding {rule} at {path}:{line} was not reported")
    for problem in problems:
        LOG.error("%s", problem)
    if problems:
        return EXIT_MISMATCH
    LOG.info("semgrep: %d finding(s), all expected", len(reported))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv))
