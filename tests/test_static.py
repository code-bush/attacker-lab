"""Checks that need no Docker: image pins and the port pre-check."""

import logging
import re
import socket
from pathlib import Path

import pytest

from scripts import check_port
from tests.conftest import FROM_LINE, REPO, SERVICES, free_port, pinned_images


def dockerfiles() -> list[Path]:
    return sorted(REPO.glob("*/Dockerfile"))


def test_every_service_has_a_dockerfile() -> None:
    assert {p.parent.name for p in dockerfiles()} == set(SERVICES)


@pytest.mark.parametrize("dockerfile", dockerfiles(), ids=lambda p: p.parent.name)
def test_every_from_is_pinned_by_tag_and_digest(dockerfile: Path) -> None:
    text = dockerfile.read_text()
    froms = [line for line in text.splitlines() if line.startswith("FROM ")]
    assert froms, f"{dockerfile}: no FROM line"
    assert len(FROM_LINE.findall(text)) == len(froms), f"{dockerfile}: a FROM lacks a digest"


def test_python_services_share_one_base_image() -> None:
    bases = {
        p.parent.name: (m["name"], m["tag"], m["digest"])
        for p in dockerfiles()
        if (m := FROM_LINE.search(p.read_text()))
    }
    assert bases["app"] == bases["metadata"]
    names = {name for name, _, _ in pinned_images()}
    assert names == {"caddy", "python"}


def test_check_port_accepts_a_free_port() -> None:
    assert check_port.main(["check_port.py", str(free_port())]) == check_port.EXIT_FREE


def test_check_port_names_lab_port_when_busy(caplog: pytest.LogCaptureFixture) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        port: int = sock.getsockname()[1]
        with caplog.at_level(logging.ERROR):
            assert check_port.main(["check_port.py", str(port)]) == check_port.EXIT_BUSY
    assert any("LAB_PORT" in r.getMessage() and str(port) in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("value", ["", "abc", "0", "70000"])
def test_check_port_rejects_bad_values(value: str) -> None:
    assert check_port.main(["check_port.py", value]) == check_port.EXIT_USAGE


MOUNT_OR_COPY_FROM = re.compile(r"(?:--mount=from=|COPY --from=)(?P<ref>[^\s,]+)")


@pytest.mark.parametrize("dockerfile", dockerfiles(), ids=lambda p: p.parent.name)
def test_images_used_at_build_time_are_pinned_by_digest(dockerfile: Path) -> None:
    """Images a build copies or mounts from (uv in the app image) carry a digest too."""
    for match in MOUNT_OR_COPY_FROM.finditer(dockerfile.read_text()):
        assert re.search(r":[\w.-]+@sha256:[0-9a-f]{64}$", match["ref"]), match["ref"]
