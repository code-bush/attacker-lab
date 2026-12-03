"""Shared fixtures: a throwaway compose project for the tests that need Docker."""

import json
import logging
import os
import re
import shutil
import socket
import subprocess
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

LOG = logging.getLogger(__name__)
REPO = Path(__file__).resolve().parent.parent
SERVICES = ("proxy", "app", "metadata")
UP_TIMEOUT = 600
CMD_TIMEOUT = 60


FROM_LINE = re.compile(
    r"^FROM (?P<name>[a-z0-9./-]+):(?P<tag>[\w.-]+)@sha256:(?P<digest>[0-9a-f]{64})\s*$",
    re.MULTILINE,
)


def pinned_images() -> list[tuple[str, str, str]]:
    found: list[tuple[str, str, str]] = []
    for dockerfile in sorted(REPO.glob("*/Dockerfile")):
        found += [
            (m["name"], m["tag"], m["digest"]) for m in FROM_LINE.finditer(dockerfile.read_text())
        ]
    return found


def free_port() -> int:
    """A port that is free on 127.0.0.1 right now."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


def unique_project(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


def run(
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: int = CMD_TIMEOUT,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    LOG.info("run: %s", " ".join(args))
    return subprocess.run(
        args,
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=check,
    )


@dataclass(frozen=True)
class Lab:
    project: str
    port: int

    @property
    def env(self) -> dict[str, str]:
        return os.environ | {"LAB_PORT": str(self.port), "COMPOSE_PROJECT_NAME": self.project}

    def compose(
        self, *args: str, timeout: int = CMD_TIMEOUT, check: bool = False
    ) -> subprocess.CompletedProcess[str]:
        return run(
            ["docker", "compose", "--project-name", self.project, *args],
            env=self.env,
            timeout=timeout,
            check=check,
        )

    def exec(self, service: str, *cmd: str) -> subprocess.CompletedProcess[str]:
        return self.compose("exec", "-T", service, *cmd)

    def container(self, service: str) -> dict[str, Any]:
        ids = self.compose("ps", "--all", "--quiet", service, check=True).stdout.split()
        assert len(ids) == 1, f"expected one {service} container, got {ids}"
        inspected: list[dict[str, Any]] = json.loads(
            run(["docker", "inspect", ids[0]], check=True).stdout
        )
        return inspected[0]

    def network(self, name: str) -> dict[str, Any]:
        inspected: list[dict[str, Any]] = json.loads(
            run(["docker", "network", "inspect", f"{self.project}_{name}"], check=True).stdout
        )
        return inspected[0]


def compose_down(project: str, env: dict[str, str]) -> None:
    result = run(
        ["docker", "compose", "--project-name", project, "down", "--volumes", "--remove-orphans"],
        env=env,
        timeout=UP_TIMEOUT,
    )
    if result.returncode != 0:
        LOG.error("teardown of %s failed: %s", project, result.stderr)
    result.check_returncode()


@pytest.fixture(scope="session")
def lab() -> Iterator[Lab]:
    """Start the lab under a unique project name; always tear it down, volumes included."""
    if shutil.which("docker") is None:
        pytest.fail("docker is not on PATH; run `pytest -m 'not docker'` to skip these tests")
    lab = Lab(project=unique_project("lab-test"), port=free_port())
    try:
        # The same path a reader takes, so the engine, port and network gates all run.
        up = run(["make", "--no-print-directory", "up"], env=lab.env, timeout=UP_TIMEOUT)
        assert up.returncode == 0, f"make up failed:\n{up.stdout}\n{up.stderr}"
        assert f"network {lab.project}_lab is isolated" in up.stderr, up.stderr
        yield lab
    finally:
        compose_down(lab.project, lab.env)


# Run in the app container after a test that may lock accounts or throttle the test's
# address, so later tests that sign in against the same lab are not refused.
UNLOCK_SIGN_INS = (
    "import sqlite3; c = sqlite3.connect('/data/lab.db');"
    " c.execute('UPDATE users SET failed_logins = 0, locked_until = NULL');"
    " c.execute('DELETE FROM login_clients');"
    " c.commit()"
)


def unlock_sign_ins(lab: Lab) -> None:
    """Undo what failed sign-ins left in the lab: every account unlocked, and every client
    address's count of failed sign-ins cleared."""
    result = lab.exec("app", "python", "-c", UNLOCK_SIGN_INS)
    assert result.returncode == 0, result.stderr
