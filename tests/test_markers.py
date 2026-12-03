"""Planted-flaw markers, the static-analysis baselines, and scripts/check_semgrep.py."""

import json
import logging
from pathlib import Path

import pytest

from scripts import check_semgrep, markers
from tests.conftest import REPO

BANDIT_BASELINE = REPO / "security" / "bandit-baseline.json"
SEMGREP_EXPECTED = REPO / "security" / "semgrep-expected.json"


def test_every_finding_has_a_marker() -> None:
    locations = markers.bandit_locations(BANDIT_BASELINE) + markers.semgrep_locations(
        SEMGREP_EXPECTED
    )
    problems = markers.unexplained(REPO, locations)
    assert problems == [], "\n".join(problems)


def test_semgrep_expected_entries_are_well_formed() -> None:
    check_semgrep.expected_findings(json.loads(SEMGREP_EXPECTED.read_text()))


# The matcher, on a file of our own, so the test above is not passing on empty baselines alone.

PLANTED = """\
import sqlite3


def search(conn: sqlite3.Connection, term: str) -> list[object]:
    # VULNERABLE (a05-sqli): the search term is pasted into the SQL
    return conn.execute(f"SELECT * FROM invoices WHERE customer = '{term}'").fetchall()
"""


@pytest.fixture
def planted(tmp_path: Path) -> Path:
    path = tmp_path / "app" / "search.py"
    path.parent.mkdir()
    path.write_text(PLANTED)
    return path


def test_marker_before_finds_the_exercise_id(planted: Path) -> None:
    assert markers.marker_before(planted, 6) == "a05-sqli"
    assert markers.marker_before(planted, 5) is None  # the marker itself
    assert markers.marker_before(planted, 1) is None  # no line before line 1
    assert markers.marker_before(planted, 99) is None


def test_unexplained_accepts_a_marked_finding(planted: Path) -> None:
    root = planted.parent.parent
    locations = [
        markers.Location("semgrep", "app/search.py", 6, "a05-sqli"),
        markers.Location("bandit", "app/search.py", 6, None),
    ]
    assert markers.unexplained(root, locations) == []


def test_unexplained_reports_missing_wrong_and_absent(planted: Path) -> None:
    root = planted.parent.parent
    problems = markers.unexplained(
        root,
        [
            markers.Location("bandit", "app/search.py", 4, None),
            markers.Location("semgrep", "app/search.py", 6, "a05-xss"),
            markers.Location("semgrep", "app/gone.py", 3, "a05-sqli"),
        ],
    )
    no_marker, wrong_id, no_file = problems
    assert "no VULNERABLE (<id>) marker" in no_marker
    assert "marker names a05-sqli, the baseline names a05-xss" in wrong_id
    assert "file not found" in no_file


def test_baseline_readers_parse_both_formats(tmp_path: Path) -> None:
    bandit = tmp_path / "bandit.json"
    bandit.write_text(
        json.dumps(
            {"results": [{"filename": "app/search.py", "line_number": 6, "test_id": "B608"}]}
        )
    )
    semgrep = tmp_path / "semgrep.json"
    semgrep.write_text(
        json.dumps([{"id": "a05-sqli", "rule": "r", "path": "app/search.py", "line": 6}])
    )
    assert markers.bandit_locations(bandit) == [
        markers.Location("bandit", "app/search.py", 6, None)
    ]
    assert markers.semgrep_locations(semgrep) == [
        markers.Location("semgrep", "app/search.py", 6, "a05-sqli")
    ]


# scripts/check_semgrep.py

RULE = "python.flask.security.xss.audit.template-unescaped-with-safe"


def report(
    *findings: tuple[str, str, int], errors: list[dict[str, object]] | None = None
) -> dict[str, object]:
    return {
        "results": [
            {"check_id": rule, "path": path, "start": {"line": line}}
            for rule, path, line in findings
        ],
        "errors": errors or [],
        "paths": {"scanned": ["app/views.py"]},
    }


def run_check(tmp_path: Path, semgrep: object, expected: object) -> int:
    report_path, expected_path = tmp_path / "semgrep.json", tmp_path / "expected.json"
    report_path.write_text(json.dumps(semgrep))
    expected_path.write_text(json.dumps(expected))
    return check_semgrep.main(["check_semgrep.py", str(report_path), str(expected_path)])


def expected_entry(rule: str = RULE, line: int = 12) -> dict[str, object]:
    return {"id": "a05-xss", "rule": rule, "path": "app/templates/invoice.html", "line": line}


def test_check_semgrep_passes_when_nothing_is_found_or_expected(tmp_path: Path) -> None:
    assert run_check(tmp_path, report(), []) == check_semgrep.EXIT_OK


def test_check_semgrep_passes_on_an_exact_match(tmp_path: Path) -> None:
    prefixed = f"home.runner.work.semgrep-rules.{RULE}"
    found = report((prefixed, "app/templates/invoice.html", 12))
    assert run_check(tmp_path, found, [expected_entry()]) == check_semgrep.EXIT_OK


def test_check_semgrep_fails_on_an_unexpected_finding(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    found = report((RULE, "app/templates/invoice.html", 12), (RULE, "app/views.py", 3))
    with caplog.at_level(logging.ERROR):
        assert run_check(tmp_path, found, [expected_entry()]) == check_semgrep.EXIT_MISMATCH
    assert "unexpected finding" in caplog.text
    assert "app/views.py:3" in caplog.text


def test_check_semgrep_fails_when_an_expected_finding_is_missing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.ERROR):
        assert run_check(tmp_path, report(), [expected_entry()]) == check_semgrep.EXIT_MISMATCH
    assert "was not reported" in caplog.text


@pytest.mark.parametrize(
    ("found", "expected"),
    [
        (("other.rule", "app/templates/invoice.html", 12), expected_entry()),
        ((RULE, "app/templates/invoice.html", 13), expected_entry()),
        ((f"x{RULE}", "app/templates/invoice.html", 12), expected_entry()),
    ],
    ids=["other-rule", "other-line", "rule-suffix-without-dot"],
)
def test_check_semgrep_matches_rule_path_and_line_exactly(
    tmp_path: Path, found: tuple[str, str, int], expected: dict[str, object]
) -> None:
    assert run_check(tmp_path, report(found), [expected]) == check_semgrep.EXIT_MISMATCH


def test_check_semgrep_counts_duplicates(tmp_path: Path) -> None:
    twice = report(
        (RULE, "app/templates/invoice.html", 12), (RULE, "app/templates/invoice.html", 12)
    )
    assert run_check(tmp_path, twice, [expected_entry()]) == check_semgrep.EXIT_MISMATCH


def test_check_semgrep_fails_on_semgrep_errors_but_not_warnings(tmp_path: Path) -> None:
    warned = report(errors=[{"level": "warn", "message": "partial parse"}])
    assert run_check(tmp_path, warned, []) == check_semgrep.EXIT_OK
    failed = report(errors=[{"level": "error", "message": "rule failed"}])
    assert run_check(tmp_path, failed, []) == check_semgrep.EXIT_MISMATCH


def test_check_semgrep_fails_when_nothing_was_scanned(tmp_path: Path) -> None:
    empty = report()
    empty["paths"] = {"scanned": []}
    assert run_check(tmp_path, empty, []) == check_semgrep.EXIT_MISMATCH


@pytest.mark.parametrize(
    "expected",
    [
        {"rule": RULE},
        [{"id": "a05-xss", "rule": RULE, "path": "x", "line": "12"}],
        [{"id": "a05-xss", "rule": RULE, "path": "x", "line": 12, "extra": 1}],
    ],
    ids=["not-a-list", "line-not-int", "extra-key"],
)
def test_check_semgrep_rejects_malformed_expected(tmp_path: Path, expected: object) -> None:
    assert run_check(tmp_path, report(), expected) == check_semgrep.EXIT_USAGE


def test_check_semgrep_rejects_bad_arguments_and_input(tmp_path: Path) -> None:
    assert check_semgrep.main(["check_semgrep.py"]) == check_semgrep.EXIT_USAGE
    missing = str(tmp_path / "missing.json")
    assert check_semgrep.main(["check_semgrep.py", missing, missing]) == check_semgrep.EXIT_USAGE
    assert run_check(tmp_path, {"not": "semgrep"}, []) == check_semgrep.EXIT_USAGE
