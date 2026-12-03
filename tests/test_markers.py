"""Planted-flaw markers, the expected scanner findings, and scripts/check_findings.py."""

import json
import logging
from pathlib import Path

import pytest

from scripts import check_findings, markers
from tests.conftest import REPO

EXPECTED = {
    "bandit": REPO / "security" / "bandit-expected.json",
    "semgrep": REPO / "security" / "semgrep-expected.json",
}


@pytest.mark.parametrize("tool", sorted(EXPECTED))
def test_expected_entries_are_well_formed(tool: str) -> None:
    check_findings.expected_keys(json.loads(EXPECTED[tool].read_text()))


@pytest.mark.parametrize("tool", sorted(EXPECTED))
def test_every_expected_id_has_a_marker_in_its_path(tool: str) -> None:
    keys = check_findings.expected_keys(json.loads(EXPECTED[tool].read_text()))
    problems = [
        f"{tool}: {path} has no VULNERABLE ({exercise}) marker"
        for _, path, exercise in keys
        if not (REPO / path).is_file() or exercise not in markers.marker_ids(REPO / path)
    ]
    assert problems == [], "\n".join(problems)


# The checker, on files of our own, so the tests above are not passing on the real ones alone.

PLANTED = """\
import sqlite3


def search(conn: sqlite3.Connection, term: str) -> list[object]:
    # VULNERABLE (a05-sqli): the search term is pasted into the SQL
    return conn.execute(f"SELECT * FROM invoices WHERE customer = '{term}'").fetchall()
"""
PATH = "app/search.py"
FLAW_LINE = 6
RULE = "python.lang.security.audit.formatted-sql-query"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    path = tmp_path / PATH
    path.parent.mkdir()
    path.write_text(PLANTED)
    return tmp_path


def test_marker_before_finds_the_exercise_id(root: Path) -> None:
    planted = root / PATH
    assert markers.marker_before(planted, FLAW_LINE) == "a05-sqli"
    assert markers.marker_before(planted, FLAW_LINE - 1) is None  # the marker itself
    assert markers.marker_before(planted, 1) is None  # no line before line 1
    assert markers.marker_before(planted, 99) is None
    assert markers.marker_ids(planted) == {"a05-sqli"}


def semgrep_report(
    *findings: tuple[str, str, int], errors: list[dict[str, object]] | None = None
) -> dict[str, object]:
    return {
        "results": [
            {"check_id": rule, "path": path, "start": {"line": line}}
            for rule, path, line in findings
        ],
        "errors": errors or [],
        "paths": {"scanned": [PATH]},
    }


def bandit_report(
    *findings: tuple[str, str, int], errors: list[dict[str, object]] | None = None
) -> dict[str, object]:
    return {
        "results": [
            {"test_id": rule, "filename": path, "line_number": line}
            for rule, path, line in findings
        ],
        "errors": errors or [],
        "metrics": {"_totals": {}, PATH: {}},
    }


def entry(rule: str = RULE, path: str = PATH, exercise: str = "a05-sqli") -> dict[str, str]:
    return {"id": exercise, "rule": rule, "path": path}


def run_check(root: Path, tool: str, report: object, expected: object) -> int:
    report_path, expected_path = root / "report.json", root / "expected.json"
    report_path.write_text(json.dumps(report))
    expected_path.write_text(json.dumps(expected))
    return check_findings.main(
        ["check_findings", tool, str(report_path), str(expected_path)], root=root
    )


OK = check_findings.EXIT_OK
MISMATCH = check_findings.EXIT_MISMATCH
USAGE = check_findings.EXIT_USAGE


def test_passes_when_nothing_is_found_or_expected(root: Path) -> None:
    assert run_check(root, "semgrep", semgrep_report(), []) == OK
    assert run_check(root, "bandit", bandit_report(), []) == OK


def test_passes_on_a_marked_finding_with_a_prefixed_rule(root: Path) -> None:
    prefixed = f"home.runner.work.semgrep-rules.{RULE}"
    found = semgrep_report((prefixed, PATH, FLAW_LINE))
    assert run_check(root, "semgrep", found, [entry()]) == OK


def test_bandit_matches_by_test_id(root: Path) -> None:
    found = bandit_report(("B608", PATH, FLAW_LINE))
    assert run_check(root, "bandit", found, [entry("B608")]) == OK
    assert run_check(root, "bandit", found, [entry("B60")]) == MISMATCH


def test_a_shifted_line_still_matches(root: Path) -> None:
    """Code above a planted flaw may change: the finding moves, the marker moves with it."""
    (root / PATH).write_text("# a new header\n\n\n" + PLANTED)
    moved = FLAW_LINE + 3
    assert run_check(root, "semgrep", semgrep_report((RULE, PATH, moved)), [entry()]) == OK
    assert run_check(root, "bandit", bandit_report(("B608", PATH, moved)), [entry("B608")]) == OK


def test_a_marker_two_lines_up_does_not_count(root: Path, caplog: pytest.LogCaptureFixture) -> None:
    gap = PLANTED.replace("the SQL\n", "the SQL\n    conn.execute('SELECT 1')\n")
    (root / PATH).write_text(gap)
    found = semgrep_report((RULE, PATH, FLAW_LINE + 1))
    with caplog.at_level(logging.ERROR):
        assert run_check(root, "semgrep", found, [entry()]) == MISMATCH
    assert "no VULNERABLE (<id>) marker" in caplog.text
    assert "was not reported" in caplog.text


def test_an_unmarked_finding_is_unexpected(root: Path, caplog: pytest.LogCaptureFixture) -> None:
    found = semgrep_report((RULE, PATH, FLAW_LINE), (RULE, PATH, 3))
    with caplog.at_level(logging.ERROR):
        assert run_check(root, "semgrep", found, [entry()]) == MISMATCH
    assert f"unexpected finding {RULE} at {PATH}:3" in caplog.text


@pytest.mark.parametrize("path", ["app/gone.py", "../outside.py", "/etc/passwd"])
def test_a_finding_in_a_missing_file_or_outside_the_root_is_unexpected(
    root: Path, path: str
) -> None:
    found = semgrep_report((RULE, path, 2))
    assert run_check(root, "semgrep", found, [entry(path=path)]) == MISMATCH


def test_the_marker_id_must_match(root: Path, caplog: pytest.LogCaptureFixture) -> None:
    found = semgrep_report((RULE, PATH, FLAW_LINE))
    with caplog.at_level(logging.ERROR):
        assert run_check(root, "semgrep", found, [entry(exercise="a05-xss")]) == MISMATCH
    assert "(marker a05-sqli)" in caplog.text
    assert "was not reported" in caplog.text


def test_fails_when_an_expected_finding_is_missing(
    root: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.ERROR):
        assert run_check(root, "semgrep", semgrep_report(), [entry()]) == MISMATCH
    assert f"expected finding {RULE} in {PATH} (marker a05-sqli) was not reported" in caplog.text


@pytest.mark.parametrize(
    ("found", "expected"),
    [
        (("other.rule", PATH, FLAW_LINE), entry()),
        ((f"x{RULE}", PATH, FLAW_LINE), entry()),
        ((RULE, PATH, FLAW_LINE), entry(path="app/other.py")),
    ],
    ids=["other-rule", "rule-suffix-without-dot", "other-path"],
)
def test_rule_and_path_must_match(
    root: Path, found: tuple[str, str, int], expected: dict[str, str]
) -> None:
    assert run_check(root, "semgrep", semgrep_report(found), [expected]) == MISMATCH


def test_duplicates_count(root: Path) -> None:
    once = semgrep_report((RULE, PATH, FLAW_LINE))
    twice = semgrep_report((RULE, PATH, FLAW_LINE), (RULE, PATH, FLAW_LINE))
    assert run_check(root, "semgrep", twice, [entry()]) == MISMATCH
    assert run_check(root, "semgrep", twice, [entry(), entry()]) == OK
    assert run_check(root, "semgrep", once, [entry(), entry()]) == MISMATCH


def test_scanner_errors_fail_but_semgrep_warnings_do_not(root: Path) -> None:
    warned = semgrep_report(errors=[{"level": "warn", "message": "partial parse"}])
    assert run_check(root, "semgrep", warned, []) == OK
    failed = semgrep_report(errors=[{"level": "error", "message": "rule failed"}])
    assert run_check(root, "semgrep", failed, []) == MISMATCH
    broken = bandit_report(errors=[{"filename": PATH, "reason": "syntax error"}])
    assert run_check(root, "bandit", broken, []) == MISMATCH


def test_fails_when_nothing_was_scanned(root: Path) -> None:
    empty = semgrep_report()
    empty["paths"] = {"scanned": []}
    assert run_check(root, "semgrep", empty, []) == MISMATCH
    nothing = bandit_report()
    nothing["metrics"] = {"_totals": {}}
    assert run_check(root, "bandit", nothing, []) == MISMATCH


@pytest.mark.parametrize(
    "expected",
    [
        {"rule": RULE},
        [{"id": "a05-sqli", "rule": RULE, "path": PATH, "line": 6}],
        [{"id": "a05-sqli", "rule": RULE}],
        [{"id": 5, "rule": RULE, "path": PATH}],
        ["a05-sqli"],
    ],
    ids=["not-a-list", "old-line-key", "no-path", "id-not-str", "not-an-object"],
)
def test_rejects_malformed_expected(root: Path, expected: object) -> None:
    assert run_check(root, "semgrep", semgrep_report(), expected) == USAGE


def test_rejects_bad_arguments_and_input(root: Path) -> None:
    assert check_findings.main(["check_findings"]) == USAGE
    missing = str(root / "missing.json")
    assert check_findings.main(["check_findings", "semgrep", missing, missing]) == USAGE
    assert check_findings.main(["check_findings", "pylint", missing, missing]) == USAGE
    assert run_check(root, "semgrep", {"not": "semgrep"}, []) == USAGE
    assert run_check(root, "bandit", {"not": "bandit"}, []) == USAGE


def test_markers_are_found_in_jinja_comments(tmp_path: Path) -> None:
    """A template's marker is a Jinja comment, which never reaches the rendered page."""
    template = tmp_path / "page.html"
    template.write_text(
        "<ul>\n"
        "  {# VULNERABLE (a05-xss): rendered as raw HTML. Do not copy. #}\n"
        "  <li>{{ body|safe }}</li>\n"
        "</ul>\n"
    )
    assert markers.marker_before(template, 3) == "a05-xss"
    assert markers.marker_before(template, 2) is None
    assert markers.marker_ids(template) == {"a05-xss"}
