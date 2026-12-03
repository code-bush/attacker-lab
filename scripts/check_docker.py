"""Docker checks around `make up`. Both fail closed.

    python3 scripts/check_docker.py engine    before anything is created: engine is new enough
    python3 scripts/check_docker.py network   after `compose create`, before start: lab
                                              network is isolated from the host

The lab network relies on the bridge option `gateway_mode_ipv4: isolated`, added in
Docker Engine 28.0.0. Without it an internal network still gets an address on the host,
and containers can reach services the host listens on through it. An older engine does
not know the option, so the engine is checked before anything is created, and the
created network is inspected before any container starts. Both checks resolve the
project the way `docker compose` does, so COMPOSE_PROJECT_NAME selects the same project
for the Makefile's compose commands and for this script.
"""

import json
import logging
import re

# Runs the docker CLI with an argument list and no shell. The only variable argument is the
# network name read from `docker compose config`; compose limits project names to [a-z0-9_-].
import subprocess  # nosec B404  # see the comment above. TODO(issue): bandit B404: check_docker.py imports subprocess to run the docker CLI
import sys
from typing import Any

LOG = logging.getLogger("check_docker")
MIN_ENGINE = (28, 0, 0)
MIN_ENGINE_TEXT = "Docker Engine 28.0.0 or newer is required"
# CVE-2025-54388: from 28.2.0 until 28.3.3, a firewalld reload could make ports published
# on a loopback address reachable from the local network (GHSA-x4rx-4gw3-53p4).
CVE_2025_54388 = ((28, 2, 0), (28, 3, 3))
GATEWAY_MODE_OPTION = "com.docker.network.bridge.gateway_mode_ipv4"
EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
VERSION = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?(?:[-+.].*)?$")


def parse_version(text: str) -> tuple[int, int, int] | None:
    match = VERSION.match(text.strip())
    if match is None:
        return None
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch or 0)


def engine_problem(version_text: str) -> str | None:
    """None if this engine version is new enough, else the reason it is not."""
    version = parse_version(version_text)
    if version is None:
        return f"{MIN_ENGINE_TEXT}; could not read the engine version from {version_text!r}"
    if version < MIN_ENGINE:
        return f"{MIN_ENGINE_TEXT}; this engine is {version_text.strip()}"
    first_bad, fixed = CVE_2025_54388
    if first_bad <= version < fixed:
        return (
            f"Docker Engine {version_text.strip()} has CVE-2025-54388: after a firewalld "
            "reload, the lab's port on 127.0.0.1 could be reachable from your local network. "
            "Docker Engine 28.3.3 or newer fixes it; upgrade Docker"
        )
    return None


def network_problem(network: dict[str, Any]) -> str | None:
    """None if the inspected lab network is isolated from the host, else what is wrong."""
    name = network.get("Name", "lab")
    if network.get("Internal") is not True:
        return f"network {name} is not internal"
    if network.get("EnableIPv6") is not False:
        return (
            f"network {name} has IPv6 enabled, which gives the host an address on it; "
            "the lab needs IPv6 off on its networks (enable_ipv6: false in compose.yaml, "
            "and nothing in the daemon's default-network-opts may turn it back on)"
        )
    options: dict[str, str] = network.get("Options") or {}
    if options.get(GATEWAY_MODE_OPTION) != "isolated":
        return f"network {name} lacks {GATEWAY_MODE_OPTION}=isolated. {MIN_ENGINE_TEXT}"
    ipam: dict[str, Any] = network.get("IPAM") or {}
    configs: list[dict[str, Any]] = ipam.get("Config") or []
    gateways: list[str] = [cfg["Gateway"] for cfg in configs if cfg.get("Gateway")]
    if gateways:
        return f"network {name} has a host-side gateway address {gateways}. {MIN_ENGINE_TEXT}"
    return None


def docker(*args: str) -> str:
    result = subprocess.run(  # nosec B603 B607  # list args, no shell; docker found on PATH. TODO(issue): bandit B603 B607: check_docker.py runs docker from PATH with an argument list
        ["docker", *args], capture_output=True, text=True, timeout=60, check=False
    )
    if result.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def check_engine() -> int:
    try:
        version_text = docker("version", "--format", "{{.Server.Version}}")
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        LOG.error("%s; could not read the engine version: %s", MIN_ENGINE_TEXT, exc)
        return EXIT_FAIL
    problem = engine_problem(version_text)
    if problem:
        LOG.error("%s", problem)
        return EXIT_FAIL
    return EXIT_OK


def check_network() -> int:
    try:
        config: dict[str, Any] = json.loads(docker("compose", "config", "--format", "json"))
        name: str = config["networks"]["lab"]["name"]
        inspected: list[dict[str, Any]] = json.loads(docker("network", "inspect", name))
    except (RuntimeError, OSError, subprocess.TimeoutExpired, KeyError, ValueError) as exc:
        LOG.error("could not inspect the lab network, so its isolation is unknown: %s", exc)
        return EXIT_FAIL
    problem = network_problem(inspected[0])
    if problem:
        LOG.error("the lab could reach this host: %s", problem)
        return EXIT_FAIL
    LOG.info("network %s is isolated from this host", name)
    return EXIT_OK


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    commands = {"engine": check_engine, "network": check_network}
    args = argv[1:]
    if len(args) != 1 or args[0] not in commands:
        LOG.error("usage: check_docker.py engine|network")
        return EXIT_USAGE
    return commands[args[0]]()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
