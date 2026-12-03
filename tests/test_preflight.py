"""The Docker checks around `make up`, with docker stubbed out: no Docker needed."""

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from scripts import check_docker
from tests.conftest import REPO, free_port

ISOLATED_NETWORK: dict[str, Any] = {
    "Name": "attacker-lab_lab",
    "Internal": True,
    "EnableIPv6": False,
    "Options": {check_docker.GATEWAY_MODE_OPTION: "isolated"},
    "IPAM": {"Driver": "default", "Config": [{"Subnet": "192.0.2.0/24"}]},
}
# What an engine older than 28.0.0 gives back: the option is kept as an unknown string,
# and the bridge still gets a gateway address on the host.
OLD_ENGINE_NETWORK: dict[str, Any] = ISOLATED_NETWORK | {
    "IPAM": {"Driver": "default", "Config": [{"Subnet": "192.0.2.0/24", "Gateway": "192.0.2.1"}]}
}


@pytest.mark.parametrize("version", ["28.0.0", "28.0.1", "28.5", "29.9.2", "30.0.0-rc.1"])
def test_engine_version_accepted(version: str) -> None:
    assert check_docker.engine_problem(version) is None


@pytest.mark.parametrize("version", ["28.0.4", "28.1.1", "28.3.3", "28.4.0"])
def test_engine_versions_outside_cve_2025_54388_accepted(version: str) -> None:
    """28.0.4 is GitHub's ubuntu-24.04 runner; 28.3.3 is the first fixed release."""
    assert check_docker.engine_problem(version) is None


@pytest.mark.parametrize("version", ["28.2.0", "28.2.2", "28.3.0", "28.3.2"])
def test_engine_versions_with_cve_2025_54388_refused(version: str) -> None:
    problem = check_docker.engine_problem(version)
    assert problem is not None
    assert "CVE-2025-54388" in problem
    assert "28.3.3 or newer" in problem


@pytest.mark.parametrize("version", ["27.5.1", "27.99.99", "20.10.24", "1.13.1"])
def test_engine_version_too_old(version: str) -> None:
    problem = check_docker.engine_problem(version)
    assert problem is not None
    assert "Docker Engine 28.0.0 or newer is required" in problem


@pytest.mark.parametrize("version", ["", "unknown", "v28", "twenty-eight", "28"])
def test_engine_version_unreadable_fails(version: str) -> None:
    problem = check_docker.engine_problem(version)
    assert problem is not None
    assert "Docker Engine 28.0.0 or newer is required" in problem


def test_isolated_network_passes() -> None:
    assert check_docker.network_problem(ISOLATED_NETWORK) is None


UNISOLATED: list[tuple[dict[str, Any], str]] = [
    (OLD_ENGINE_NETWORK, "gateway"),
    (ISOLATED_NETWORK | {"Options": {}}, check_docker.GATEWAY_MODE_OPTION),
    (ISOLATED_NETWORK | {"Options": None}, check_docker.GATEWAY_MODE_OPTION),
    (ISOLATED_NETWORK | {"Internal": False}, "not internal"),
    (ISOLATED_NETWORK | {"EnableIPv6": True}, "IPv6"),
    (ISOLATED_NETWORK | {"EnableIPv6": None}, "IPv6"),
]


@pytest.mark.parametrize(
    ("network", "expected"),
    UNISOLATED,
    ids=["host-gateway", "option-absent", "options-null", "not-internal", "ipv6", "ipv6-unknown"],
)
def test_unisolated_network_fails(network: dict[str, Any], expected: str) -> None:
    problem = check_docker.network_problem(network)
    assert problem is not None
    assert expected in problem


def test_ipv6_problem_is_not_blamed_on_the_engine_version() -> None:
    problem = check_docker.network_problem(ISOLATED_NETWORK | {"EnableIPv6": True})
    assert problem is not None
    assert "IPv6" in problem
    assert check_docker.MIN_ENGINE_TEXT not in problem


FAKE_DOCKER = """#!{python}
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_DOCKER_LOG"], "a") as log:
    log.write(" ".join(args) + "\\n")
if args[:1] == ["version"]:
    sys.stdout.write(os.environ["FAKE_ENGINE_VERSION"] + "\\n")
elif args[:2] == ["compose", "config"]:
    sys.stdout.write(json.dumps({{"name": "fake", "networks": {{"lab": {{"name": "fake_lab"}}}}}}))
elif args[:2] == ["network", "inspect"]:
    sys.stdout.write(os.environ["FAKE_NETWORK_JSON"])
sys.exit(0)
"""


def make_up(tmp_path: Path, version: str, network: dict[str, Any]) -> tuple[int, str, list[str]]:
    """Run `make up` with a fake `docker` first on PATH; return exit, output, docker calls."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "docker"
    fake.write_text(FAKE_DOCKER.format(python=sys.executable))
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    log = tmp_path / "docker-calls.log"
    log.touch()
    env = os.environ | {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "FAKE_DOCKER_LOG": str(log),
        "FAKE_ENGINE_VERSION": version,
        "FAKE_NETWORK_JSON": json.dumps([network]),
        "LAB_PORT": str(free_port()),
        "PYTHON": sys.executable,
    }
    result = subprocess.run(
        ["make", "--no-print-directory", "up"],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return result.returncode, result.stdout + result.stderr, log.read_text().splitlines()


def test_make_up_refuses_an_old_engine_before_starting(tmp_path: Path) -> None:
    code, output, calls = make_up(tmp_path, "27.5.1", ISOLATED_NETWORK)
    assert code != 0, output
    assert "Docker Engine 28.0.0 or newer is required" in output
    assert not any(call.startswith("compose up") for call in calls), calls


def test_make_up_refuses_an_unreadable_engine_version(tmp_path: Path) -> None:
    code, output, calls = make_up(tmp_path, "garbage", ISOLATED_NETWORK)
    assert code != 0, output
    assert "Docker Engine 28.0.0 or newer is required" in output
    assert not any(call.startswith("compose up") for call in calls), calls


def first_call(calls: list[str], prefix: str) -> int:
    """Index of the first docker call that starts with prefix, or -1."""
    return next((i for i, call in enumerate(calls) if call.startswith(prefix)), -1)


@pytest.mark.parametrize(
    ("network", "expected"),
    [(OLD_ENGINE_NETWORK, "gateway"), (ISOLATED_NETWORK | {"EnableIPv6": True}, "IPv6")],
    ids=["host-gateway", "ipv6"],
)
def test_make_up_removes_the_lab_before_start_when_not_isolated(
    tmp_path: Path, network: dict[str, Any], expected: str
) -> None:
    code, output, calls = make_up(tmp_path, "28.0.0", network)
    assert code != 0, output
    assert expected in output
    created, inspected = first_call(calls, "compose create"), first_call(calls, "network inspect")
    assert 0 <= created < inspected, calls
    assert first_call(calls, "compose up") == -1, f"the lab was started: {calls}"
    assert any(call.startswith("compose down") for call in calls[inspected:]), calls


def test_make_up_checks_the_network_before_starting(tmp_path: Path) -> None:
    code, output, calls = make_up(tmp_path, "28.0.0", ISOLATED_NETWORK)
    assert code == 0, output
    created = first_call(calls, "compose create")
    inspected = first_call(calls, "network inspect")
    started = first_call(calls, "compose up")
    assert 0 <= created < inspected < started, calls


def test_make_up_succeeds_with_an_isolated_network(tmp_path: Path) -> None:
    code, output, calls = make_up(tmp_path, "28.0.0", ISOLATED_NETWORK)
    assert code == 0, output
    assert not any(call.startswith("compose down") for call in calls), calls


def test_compose_command_cannot_be_overridden() -> None:
    """A command-line COMPOSE must not split what is checked from what is started."""
    result = subprocess.run(
        ["make", "--no-print-directory", "-n", "up", "COMPOSE=docker compose -p other"],
        cwd=REPO,
        env=os.environ | {"COMPOSE": "docker compose -p other-env"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "other" not in result.stdout, result.stdout
    commands = [line for line in result.stdout.splitlines() if "docker compose" in line]
    for step in ("docker compose create --build", "docker compose up --detach --wait"):
        assert any(step in line for line in commands), (step, result.stdout)
    assert "check_docker.py network" in result.stdout
