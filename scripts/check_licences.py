"""Check the licences of every distribution in a Python environment against an allowlist.

    <environment>/bin/python scripts/check_licences.py

Run it with the interpreter of an environment that holds only the app's runtime
dependencies (CI builds one from `uv export --no-default-groups`). Standard library only,
so it runs in that environment without adding anything to it.

Each distribution's licence comes from its metadata, in this order: the SPDX
License-Expression (PEP 639), else the "License :: OSI Approved :: ..." classifiers, else
the free-text License field. Exit 0 when every licence is on the allowlist; exit 1 when one
is not, or cannot be read; exit 2 when the environment holds no distributions.
"""

import logging
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from importlib import metadata

LOG = logging.getLogger("check_licences")
EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_EMPTY = 2

# Permissive licences only. ZPL-2.1 is here for waitress, the app's WSGI server: a
# permissive, OSI-approved licence with no copyleft terms. MIT-0 is here for cffi, which
# cryptography needs: MIT No Attribution, OSI-approved, the MIT licence without even its
# notice requirement.
ALLOWED = frozenset(
    {
        "MIT",
        "MIT-0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "Apache-2.0",
        "ISC",
        "PSF-2.0",
        "MPL-2.0",
        "ZPL-2.1",
    }
)
# Trove classifiers name a licence family; BSD's covers both the 2- and 3-clause forms,
# which are both allowed.
CLASSIFIERS = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: BSD License": "BSD-3-Clause",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "License :: OSI Approved :: Zope Public License": "ZPL-2.1",
}
LICENSE_FIELD = {"MIT": "MIT", "BSD": "BSD-3-Clause", "ZPL 2.1": "ZPL-2.1", "ISC": "ISC"}


@dataclass(frozen=True)
class Verdict:
    name: str
    version: str
    licences: tuple[str, ...]  # SPDX IDs found, empty if none could be read
    source: str

    @property
    def allowed(self) -> bool:
        return bool(self.licences) and all(lic in ALLOWED for lic in self.licences)


def spdx_ids(expression: str) -> tuple[str, ...]:
    """The licence IDs in a simple SPDX expression. AND, OR and WITH all have to pass."""
    words = expression.replace("(", " ").replace(")", " ").split()
    return tuple(w for w in words if w.upper() not in {"AND", "OR", "WITH"})


def judge(
    name: str, version: str, expression: str | None, classifiers: list[str], field: str | None
) -> Verdict:
    if expression:
        return Verdict(name, version, spdx_ids(expression), "License-Expression")
    classifiers = [c for c in classifiers if c.startswith("License ::")]
    if classifiers:
        found = tuple(CLASSIFIERS.get(c, f"unknown classifier {c!r}") for c in classifiers)
        return Verdict(name, version, found, "classifier")
    field = (field or "").strip()
    if field:
        # A bare SPDX ID in the free-text field counts as that ID.
        spdx = field if field in ALLOWED else LICENSE_FIELD.get(field, f"unknown {field!r}")
        return Verdict(name, version, (spdx,), "License")
    return Verdict(name, version, (), "none")


def verdicts(dists: Iterable[metadata.Distribution]) -> list[Verdict]:
    found: list[Verdict] = []
    for dist in dists:
        meta = dist.metadata
        found.append(
            judge(
                meta["Name"],
                meta["Version"],
                meta.get("License-Expression"),
                meta.get_all("Classifier") or [],
                meta.get("License"),
            )
        )
    return sorted(found, key=lambda v: v.name.lower())


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    results = verdicts(metadata.distributions())
    if not results:
        LOG.error("no distributions found in %s; nothing was checked", sys.prefix)
        return EXIT_EMPTY
    for v in results:
        LOG.info(
            "%-14s %-9s %-28s (%s) %s",
            v.name,
            v.version,
            " ".join(v.licences) or "-",
            v.source,
            "ok" if v.allowed else "REFUSED",
        )
    refused = [v.name for v in results if not v.allowed]
    if refused:
        LOG.error(
            "licences not on the allowlist (%s), or unreadable: %s",
            ", ".join(sorted(ALLOWED)),
            ", ".join(refused),
        )
        return EXIT_REFUSED
    LOG.info("%d distributions, all licences allowed", len(results))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
