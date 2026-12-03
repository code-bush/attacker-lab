# exercises/a03: vulnerable and outdated components

> **Never installed, never imported.** Nothing in the lab, its image, its tests or its
> tools installs or imports anything listed here. This directory holds a dependency list
> and nothing else (no Python source), and exists only to be audited.

`pyproject.toml` is the dependency list of a made-up project that stopped updating years
ago. Each `==` pin is an old release of a well-known package with published security
advisories: Flask, Jinja2, PyYAML, requests and urllib3. The A03 post (Software Supply
Chain Failures in the OWASP Top 10 2025) uses it to show what a dependency audit and a
software bill of materials (SBOM) find.

## Audit it

From the repository root:

```console
make a03-audit
```

That runs the lab's own `pip-audit` (a dev dependency in `uv.lock`) twice, against the
pins in `exercises/a03/pyproject.toml` only:

1. `--format json`: the advisories (PYSEC, GHSA and CVE IDs) and the first release that
   fixes each, in `build/a03/audit.json`.
2. `--format cyclonedx-json`: a CycloneDX SBOM of the same pins, with the advisories
   attached, in `build/a03/sbom.cdx.json`. Git ignores `build/`.

Both read the pins as they are, with `--strict --no-deps --disable-pip`: nothing is
downloaded or installed, and the only network traffic is the advisory lookups.

pip-audit exits 1 both when it finds advisories and when it fails (no network, an advisory
service error), so `make a03-audit` does not trust the exit code. `scripts/a03_audit.py`
checks what pip-audit wrote: both files present, every pin audited, advisories listed. It
then prints one line per distinct advisory. If the evidence is missing, the target fails.

## Why the repository's own checks ignore it

- CI's `pip-audit` and licence check read only the app's requirements, exported from the
  root `uv.lock`, so they never see this directory.
- Dependabot version updates watch `uv.lock` at the repository root (`directory: "/"` in
  `.github/dependabot.yml`) and will not propose upgrades here.
- GitHub's dependency graph may still read this `pyproject.toml` and raise Dependabot
  **alerts** for it once the repository is public. That is expected: these pins are the
  exercise. Dismiss them as "vulnerable code is not actually used".
- Dependabot **security updates** (a repository setting, separate from the version updates
  above) would open pull requests that bump these pins once the alerts fire. Keep them off
  for this repository, or close those pull requests: merging one breaks the exercise.
