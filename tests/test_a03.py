"""A03 exercise: exercises/a03/ is a dependency list to audit, never a project to run.

The live audit needs the network and is `make a03-audit`, not a test. These checks need
neither."""

import json
import re
import tomllib
from pathlib import Path

import pytest

from scripts import a03_audit
from tests.conftest import REPO

A03 = REPO / "exercises" / "a03"
# One requirement, pinned to one exact release: name==version, nothing else.
EXACT_PIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9][A-Za-z0-9.+!-]*")


def test_a03_has_no_python_source() -> None:
    sources = sorted(p.relative_to(REPO) for p in A03.rglob("*") if p.suffix in {".py", ".pyi"})
    assert sources == [], f"exercises/a03 must hold no Python source: {sources}"


def test_a03_is_a_dependency_list_and_its_readme() -> None:
    files = sorted(p.name for p in A03.iterdir())
    assert files == ["README.md", "pyproject.toml"]


def test_every_a03_dependency_is_pinned_exactly() -> None:
    project = tomllib.loads((A03 / "pyproject.toml").read_text(encoding="utf-8"))
    dependencies = project["project"]["dependencies"]
    assert dependencies, "exercises/a03/pyproject.toml lists no dependencies"
    loose = [d for d in dependencies if not EXACT_PIN.fullmatch(d)]
    assert loose == [], f"not pinned with ==: {loose}"
    # Nothing else that an installer or an auditor could pick up unpinned.
    assert set(project) == {"project"}
    assert "optional-dependencies" not in project["project"]


def test_a03_readme_says_it_is_never_installed() -> None:
    readme = (A03 / "README.md").read_text(encoding="utf-8")
    assert "Never installed, never imported." in readme
    assert "make a03-audit" in readme


def test_the_labs_own_audits_do_not_read_a03() -> None:
    """CI audits and licence-checks the app's exported requirements from the root uv.lock,
    and the root project never lists exercises/ as a workspace member."""
    ci = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "exercises" not in ci
    root = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    assert "workspace" not in root.get("tool", {}).get("uv", {})
    assert "a03-old-components" not in (REPO / "uv.lock").read_text(encoding="utf-8")


# scripts/a03_audit.py: the audit is judged by the files pip-audit wrote, since its exit
# code is 1 both for "advisories found" and for its own failures.

PINS = "flask==0.12.2\nurllib3==1.24.1\n"


def vuln(vid: str, *aliases: str) -> dict[str, object]:
    return {"id": vid, "fix_versions": ["9.9"], "aliases": list(aliases)}


FLASK: dict[str, object] = {
    "name": "flask",
    "version": "0.12.2",
    "vulns": [vuln("PYSEC-1", "CVE-1")],
}


def report(urllib3_vulns: list[dict[str, object]]) -> dict[str, object]:
    return {
        "dependencies": [FLASK, {"name": "urllib3", "version": "1.24.1", "vulns": urllib3_vulns}]
    }


# pip-audit can list one advisory twice, with different aliases: one row, both aliases.
GOOD_REPORT = report([vuln("PYSEC-2", "CVE-2"), vuln("PYSEC-2", "GHSA-2")])
GOOD_SBOM: dict[str, object] = {
    "bomFormat": "CycloneDX",
    "components": [
        {"name": "flask", "version": "0.12.2"},
        {"name": "urllib3", "version": "1.24.1"},
    ],
    "vulnerabilities": [{"id": "PYSEC-1"}, {"id": "PYSEC-2"}],
}


def run_check(tmp_path: Path, audit: object | None, sbom: object | None) -> int:
    pins, audit_path, sbom_path = (
        tmp_path / "pins.txt",
        tmp_path / "audit.json",
        tmp_path / "sbom.cdx.json",
    )
    pins.write_text(PINS, encoding="utf-8")
    if audit is not None:
        audit_path.write_text(json.dumps(audit), encoding="utf-8")
    if sbom is not None:
        sbom_path.write_text(json.dumps(sbom), encoding="utf-8")
    return a03_audit.main(["a03_audit", "check", str(pins), str(audit_path), str(sbom_path)])


def test_a03_pins_come_from_the_pyproject(capsys: pytest.CaptureFixture[str]) -> None:
    assert a03_audit.main(["a03_audit", "pins", str(A03 / "pyproject.toml")]) == 0
    project = tomllib.loads((A03 / "pyproject.toml").read_text(encoding="utf-8"))
    assert capsys.readouterr().out.splitlines() == project["project"]["dependencies"]


def test_a03_check_passes_on_a_complete_audit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_check(tmp_path, GOOD_REPORT, GOOD_SBOM) == a03_audit.EXIT_OK
    out = capsys.readouterr().out.splitlines()
    assert out[:2] == [
        "flask  0.12.2  PYSEC-1  9.9  CVE-1",
        "urllib3  1.24.1  PYSEC-2  9.9  CVE-2, GHSA-2",
    ]
    assert out[2].startswith("2 distinct advisories in 2 packages;")


@pytest.mark.parametrize(
    ("audit", "sbom", "says"),
    [
        (None, GOOD_SBOM, "audit.json is missing"),
        (GOOD_REPORT, None, "sbom.cdx.json is missing"),
        (report([]), GOOD_SBOM, "no advisories for urllib3"),
        (
            {"dependencies": [{"name": "flask", "version": "0.12.2", "skip_reason": "x"}]},
            GOOD_SBOM,
            "skipped flask",
        ),
        ({"dependencies": [FLASK]}, GOOD_SBOM, "the audit covered"),
        (GOOD_REPORT, {**GOOD_SBOM, "vulnerabilities": []}, "no vulnerabilities"),
        (GOOD_REPORT, {**GOOD_SBOM, "components": []}, "the SBOM lists"),
        (GOOD_REPORT, {**GOOD_SBOM, "bomFormat": "SPDX"}, "not a CycloneDX"),
    ],
    ids=[
        "no-report",
        "no-sbom",
        "a-pin-without-advisories",
        "a-pin-skipped",
        "a-pin-missing",
        "sbom-without-vulnerabilities",
        "sbom-without-components",
        "not-cyclonedx",
    ],
)
def test_a03_check_fails_without_the_evidence(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, audit: object, sbom: object, says: str
) -> None:
    assert run_check(tmp_path, audit, sbom) == a03_audit.EXIT_FAILED
    assert says in caplog.text
