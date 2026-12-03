"""The A03 exercise's audit, judged by what it wrote rather than by pip-audit's exit code.

    python3 -m scripts.a03_audit pins <exercises/a03/pyproject.toml>
    python3 -m scripts.a03_audit check <pins.txt> <audit.json> <sbom.cdx.json>

``pins`` prints the dependency list of the never-installed A03 project, one requirement per
line, for pip-audit's ``-r``.

``check`` reads pip-audit's JSON report and its CycloneDX SBOM of those pins. pip-audit
exits 1 both when it finds advisories and when it fails (no network, an advisory service
error, a dependency it could not read), so `make a03-audit` cannot tell the two apart by
the exit code. This does: both files must exist and parse, every pin must be in both with
nothing skipped, and each must list at least one advisory, as these pins are chosen to.
On success it prints one line per distinct advisory (pip-audit's own table repeats
rows) and exits 0. Exit 1 if the evidence is missing or incomplete, 2 on bad arguments.
"""

import json
import logging
import sys
import tomllib
from pathlib import Path
from typing import Any, cast

LOG = logging.getLogger("a03_audit")
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
PINS_ARGC = 3
CHECK_ARGC = 5


class AuditError(Exception):
    """The audit's output does not show a complete audit."""


def pins(pyproject: Path) -> list[str]:
    project = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    dependencies = cast("list[str]", project["project"]["dependencies"])
    return list(dependencies)


def pinned(requirements: Path) -> dict[str, str]:
    """name (lower case) to version, from name==version lines."""
    found: dict[str, str] = {}
    for line in requirements.read_text(encoding="utf-8").splitlines():
        name, sep, version = line.strip().partition("==")
        if not sep or not name or not version:
            raise AuditError(f"{requirements}: {line!r} is not pinned with ==")
        found[name.lower()] = version
    if not found:
        raise AuditError(f"{requirements} lists no dependencies")
    return found


def load(path: Path, what: str) -> dict[str, Any]:
    if not path.is_file():
        raise AuditError(f"pip-audit wrote no {what} ({path} is missing): the audit did not run")
    try:
        data: object = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise AuditError(f"{path} is not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise AuditError(f"{path} is not a JSON object")
    return cast("dict[str, Any]", data)


def advisories(report: dict[str, Any], expected: dict[str, str]) -> list[tuple[str, ...]]:
    """(name, version, id, fixed in, aliases) per distinct advisory in pip-audit's JSON. An
    advisory listed twice is one row, with the aliases of both."""
    fixed_in: dict[tuple[str, str, str], str] = {}
    aliases: dict[tuple[str, str, str], set[str]] = {}
    seen: dict[str, str] = {}
    for dep in cast("list[dict[str, Any]]", report.get("dependencies", [])):
        name, version = str(dep.get("name", "")).lower(), str(dep.get("version", ""))
        if "skip_reason" in dep:
            raise AuditError(f"pip-audit skipped {name}: {dep['skip_reason']}")
        seen[name] = version
        vulns = cast("list[dict[str, Any]]", dep.get("vulns", []))
        if not vulns:
            raise AuditError(f"pip-audit found no advisories for {name}=={version}")
        for vuln in vulns:
            key = (name, version, str(vuln.get("id", "")))
            fixed_in[key] = ",".join(cast("list[str]", vuln.get("fix_versions", [])))
            aliases.setdefault(key, set()).update(cast("list[str]", vuln.get("aliases", [])))
    if seen != expected:
        raise AuditError(
            f"the audit covered {sorted(seen.items())}, not {sorted(expected.items())}"
        )
    return [(*key, fixed_in[key], ", ".join(sorted(aliases[key]))) for key in sorted(fixed_in)]


def check_sbom(sbom: dict[str, Any], expected: dict[str, str]) -> int:
    """The number of vulnerabilities the SBOM lists, after checking its components."""
    if sbom.get("bomFormat") != "CycloneDX":
        raise AuditError("the SBOM is not a CycloneDX document")
    components = cast("list[dict[str, Any]]", sbom.get("components", []))
    listed = {str(c.get("name", "")).lower(): str(c.get("version", "")) for c in components}
    if listed != expected:
        raise AuditError(f"the SBOM lists {sorted(listed.items())}, not the pins")
    vulnerabilities = cast("list[object]", sbom.get("vulnerabilities", []))
    if not vulnerabilities:
        raise AuditError("the SBOM lists no vulnerabilities")
    return len(vulnerabilities)


def check(requirements: Path, report_path: Path, sbom_path: Path) -> list[str]:
    expected = pinned(requirements)
    rows = advisories(load(report_path, "audit report"), expected)
    count = check_sbom(load(sbom_path, "SBOM"), expected)
    lines = ["  ".join(row) for row in rows]
    lines.append(
        f"{len(rows)} distinct advisories in {len(expected)} packages;"
        f" CycloneDX SBOM with {count} vulnerabilities at {sbom_path}"
    )
    return lines


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    command = argv[1] if len(argv) > 1 else ""
    try:
        if command == "pins" and len(argv) == PINS_ARGC:
            out = pins(Path(argv[2]))
        elif command == "check" and len(argv) == CHECK_ARGC:
            out = check(Path(argv[2]), Path(argv[3]), Path(argv[4]))
        else:
            LOG.error(__doc__)
            return EXIT_USAGE
    except AuditError as exc:
        LOG.error("a03-audit failed: %s", exc)
        return EXIT_FAILED
    sys.stdout.write("".join(line + "\n" for line in out))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv))
