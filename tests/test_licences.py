"""scripts/check_licences.py: how a distribution's licence is read and judged."""

import subprocess
import sys

import pytest

from scripts import check_licences as cl
from tests.conftest import REPO

GPL_CLASSIFIER = "License :: OSI Approved :: GNU General Public License v3 (GPLv3)"


@pytest.mark.parametrize(
    ("expression", "classifiers", "field", "licences", "allowed"),
    [
        ("BSD-3-Clause", [], None, ("BSD-3-Clause",), True),
        ("MIT OR Apache-2.0", [], None, ("MIT", "Apache-2.0"), True),
        ("MIT-0", [], None, ("MIT-0",), True),
        ("Apache-2.0 OR BSD-3-Clause", [], None, ("Apache-2.0", "BSD-3-Clause"), True),
        ("GPL-3.0-only", [], None, ("GPL-3.0-only",), False),
        ("MIT AND GPL-2.0-or-later", [], None, ("MIT", "GPL-2.0-or-later"), False),
        (None, ["License :: OSI Approved :: MIT License"], None, ("MIT",), True),
        (None, ["License :: OSI Approved :: Zope Public License"], "ZPL 2.1", ("ZPL-2.1",), True),
        (
            None,
            [GPL_CLASSIFIER],
            None,
            ("unknown classifier " + repr(GPL_CLASSIFIER),),
            False,
        ),
        (None, ["Programming Language :: Python"], "MIT", ("MIT",), True),
        (None, [], "Proprietary", ("unknown 'Proprietary'",), False),
        (None, [], "Apache-2.0", ("Apache-2.0",), True),
        (None, [], None, (), False),
    ],
)
def test_judge(
    expression: str | None,
    classifiers: list[str],
    field: str | None,
    licences: tuple[str, ...],
    allowed: bool,
) -> None:
    verdict = cl.judge("pkg", "1.0", expression, classifiers, field)
    assert verdict.licences == licences
    assert verdict.allowed is allowed


def test_license_expression_wins_over_classifiers() -> None:
    verdict = cl.judge(
        "pkg", "1.0", "GPL-3.0-only", ["License :: OSI Approved :: MIT License"], None
    )
    assert verdict.source == "License-Expression"
    assert not verdict.allowed


def test_refuses_this_environment_with_its_dev_tools() -> None:
    """The dev environment holds GPL and LGPL tools (semgrep is LGPL), so the checker must
    refuse it: a check that only ever passes would prove nothing."""
    result = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "check_licences.py")],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == cl.EXIT_REFUSED, result.stderr
    assert "REFUSED" in result.stderr
