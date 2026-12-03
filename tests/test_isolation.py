"""The lab's safety claims, checked against a real compose run.

- The host reaches the app through the proxy on 127.0.0.1, and on nothing else.
- The app has no route out: not to the internet, not to DNS, not to the host.
- The fake metadata service is reachable from inside the lab (the SSRF exercise relies on
  it) and not from the host.
- The proxy forwards to the app only; it is not a way out for anything inside the lab.
"""

import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from http import HTTPStatus
from typing import Any

import pytest

from scripts import check_docker
from tests.conftest import (
    SERVICES,
    Lab,
    compose_down,
    free_port,
    pinned_images,
    run,
    unique_project,
)

CREDENTIALS_PATH = "/latest/meta-data/iam/security-credentials/lab-role"
FAKE_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
INTERNET_PROBE_TARGET = ("1.1.1.1", 443)
DNS_PROBE_NAME = "example.com"
PROXY_CONTAINER_PORT = 8080
PROBE_GOT_THROUGH = 3

# Runs inside a container. Exit 0 means the attempt failed, as it must; exit 3 means it
# got through. Any other exit code (a crash, a missing interpreter) fails the test too.
CONNECT_PROBE = """
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
try:
    socket.create_connection((host, port), timeout=5).close()
except OSError as exc:
    sys.stdout.write(f"blocked: {exc!r}\\n")
    sys.exit(0)
sys.stdout.write(f"CONNECTED to {host}:{port}\\n")
sys.exit(3)
"""
RESOLVE_PROBE = """
import socket, sys
try:
    addrs = socket.getaddrinfo(sys.argv[1], 443)
except OSError as exc:
    sys.stdout.write(f"blocked: {exc!r}\\n")
    sys.exit(0)
sys.stdout.write(f"RESOLVED {sys.argv[1]} to {addrs!r}\\n")
sys.exit(3)
"""
FETCH_PROBE = """
import sys, urllib.request
with urllib.request.urlopen(sys.argv[1], timeout=5) as resp:
    sys.stdout.write(f"{resp.status}\\n")
    sys.stdout.write(resp.read().decode())
"""

pytestmark = pytest.mark.docker


def http_get(url: str, headers: dict[str, str] | None = None) -> tuple[int, str]:
    request = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=10) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def raw_request(port: int, payload: bytes) -> bytes:
    """Send bytes to the proxy as they are, to try requests urllib will not form."""
    data = b""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.sendall(payload)
        try:
            while chunk := sock.recv(65536):
                data += chunk
        except TimeoutError:
            pass
    return data


def compose_ps(lab: Lab) -> list[dict[str, Any]]:
    out = lab.compose("ps", "--all", "--format", "json", check=True).stdout
    return [json.loads(line) for line in out.splitlines() if line.strip()]


def publishers(row: dict[str, Any]) -> list[dict[str, Any]]:
    """Ports a container actually publishes on the host (PublishedPort 0 means none)."""
    entries: list[dict[str, Any]] = row.get("Publishers") or []
    return [entry for entry in entries if entry.get("PublishedPort")]


def lab_ip(lab: Lab, service: str) -> str:
    networks: dict[str, Any] = lab.container(service)["NetworkSettings"]["Networks"]
    ip: str = networks[f"{lab.project}_lab"]["IPAddress"]
    assert ip, f"{service} has no address on the lab network"
    return ip


def host_ipv4_addresses() -> list[str]:
    """Every IPv4 address the host holds, bridges included (Linux, iproute2)."""
    out = run(["ip", "-json", "-4", "addr", "show"], check=True).stdout
    links: list[dict[str, Any]] = json.loads(out)
    return [info["local"] for link in links for info in link.get("addr_info", [])]


def test_host_reaches_app_on_loopback(lab: Lab) -> None:
    status, body = http_get(f"http://127.0.0.1:{lab.port}/healthz")
    assert status == HTTPStatus.OK
    assert body == "ok\n"


def test_app_is_not_published_on_other_interfaces(lab: Lab) -> None:
    rows = compose_ps(lab)
    assert sorted(row["Service"] for row in rows) == sorted(SERVICES)
    published = [(row["Service"], pub) for row in rows for pub in publishers(row)]
    assert published, "the proxy publishes nothing; the lab is unreachable"
    for service, pub in published:
        assert service == "proxy", f"{service} publishes a port: {pub}"
        assert pub["URL"] == "127.0.0.1", f"published on {pub['URL']}, not loopback: {pub}"
        assert pub["URL"] not in ("0.0.0.0", "::", "")
        assert pub["PublishedPort"] == lab.port
        assert pub["TargetPort"] == PROXY_CONTAINER_PORT


def test_compose_network_layout(lab: Lab) -> None:
    config: dict[str, Any] = json.loads(
        lab.compose("config", "--format", "json", check=True).stdout
    )
    services: dict[str, Any] = config["services"]
    assert sorted(services["proxy"]["networks"]) == ["edge", "lab"]
    assert sorted(services["app"]["networks"]) == ["lab"]
    assert sorted(services["metadata"]["networks"]) == ["lab"]
    assert not services["app"].get("ports")
    assert not services["metadata"].get("ports")

    edge, lab_net = lab.network("edge"), lab.network("lab")
    assert edge["Internal"] is False
    assert lab_net["Internal"] is True
    assert edge["EnableIPv6"] is False
    assert lab_net["EnableIPv6"] is False
    # No address for the host on the lab bridge, so the host is not a gateway out of it.
    assert lab_net["Options"].get("com.docker.network.bridge.gateway_mode_ipv4") == "isolated"
    assert all(not cfg.get("Gateway") for cfg in lab_net["IPAM"]["Config"])
    attached = sorted(c["Name"].split("-")[-2] for c in lab_net["Containers"].values())
    assert attached == sorted(SERVICES)
    attached_edge = sorted(c["Name"].split("-")[-2] for c in edge["Containers"].values())
    assert attached_edge == ["proxy"]


def test_post_start_network_check_passes(lab: Lab) -> None:
    """The check `make up` runs after start agrees the running lab network is isolated."""
    assert check_docker.network_problem(lab.network("lab")) is None
    result = run([sys.executable, "scripts/check_docker.py", "network"], env=lab.env)
    assert result.returncode == check_docker.EXIT_OK, result.stderr


def test_app_cannot_reach_the_internet(lab: Lab) -> None:
    host, port = INTERNET_PROBE_TARGET
    connect = lab.exec("app", "python", "-c", CONNECT_PROBE, host, str(port))
    assert connect.returncode == 0, f"app reached {host}:{port}: {connect.stdout}{connect.stderr}"
    assert connect.stdout.startswith("blocked:")

    resolve = lab.exec("app", "python", "-c", RESOLVE_PROBE, DNS_PROBE_NAME)
    assert resolve.returncode == 0, f"app resolved {DNS_PROBE_NAME}: {resolve.stdout}"
    assert resolve.stdout.startswith("blocked:")


def test_app_has_no_ipv6_address_beyond_loopback(lab: Lab) -> None:
    if6 = lab.exec("app", "cat", "/proc/net/if_inet6")
    if if6.returncode != 0:
        assert "No such file" in if6.stderr, if6.stderr  # IPv6 off in the kernel: no addresses
        return
    interfaces = {line.split()[-1] for line in if6.stdout.splitlines() if line.strip()}
    assert interfaces <= {"lo"}, f"app has IPv6 on {interfaces}:\n{if6.stdout}"


def test_app_routing_table_has_no_default_route(lab: Lab) -> None:
    routes = lab.exec("app", "cat", "/proc/net/route")
    assert routes.returncode == 0, routes.stderr
    destinations = [line.split()[1] for line in routes.stdout.splitlines()[1:] if line.strip()]
    assert destinations, "no routes at all; the probe is not reading what it should"
    assert "00000000" not in destinations, f"app has a default route:\n{routes.stdout}"


def internet_reachable_from_host() -> bool:
    try:
        socket.create_connection(INTERNET_PROBE_TARGET, timeout=5).close()
        socket.getaddrinfo(DNS_PROBE_NAME, 443)
    except OSError:
        return False
    return True


def test_control_the_same_probes_succeed_off_the_lab_network(lab: Lab) -> None:
    """Shows the probes above can see egress: run them on the edge network instead."""
    if not internet_reachable_from_host():
        pytest.skip("the host itself has no internet access, so there is no control")
    host, port = INTERNET_PROBE_TARGET
    base = [
        "docker",
        "run",
        "--rm",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        f"--network={lab.project}_edge",
        "attacker-lab/app:dev",
        "python",
        "-c",
    ]
    connect = run([*base, CONNECT_PROBE, host, str(port)])
    assert connect.returncode == PROBE_GOT_THROUGH, (
        f"control connect failed: {connect.stdout}{connect.stderr}"
    )
    resolve = run([*base, RESOLVE_PROBE, DNS_PROBE_NAME])
    assert resolve.returncode == PROBE_GOT_THROUGH, (
        f"control resolve failed: {resolve.stdout}{resolve.stderr}"
    )


@pytest.fixture
def host_listener() -> Iterator[tuple[int, list[str]]]:
    """A TCP listener on every host IPv4 address; records any peer that connects."""
    connections: list[str] = []
    server = socket.create_server(("0.0.0.0", 0))
    server.settimeout(0.5)
    stop = threading.Event()

    def accept() -> None:
        while not stop.is_set():
            try:
                conn, peer = server.accept()
            except TimeoutError:
                continue
            connections.append(str(peer))
            conn.close()

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    try:
        yield server.getsockname()[1], connections
    finally:
        stop.set()
        thread.join(timeout=5)
        server.close()


def test_app_cannot_reach_the_host(lab: Lab, host_listener: tuple[int, list[str]]) -> None:
    port, connections = host_listener
    addresses = host_ipv4_addresses()
    assert "127.0.0.1" in addresses, "could not list the host's addresses"
    for address in addresses:
        probe = lab.exec("app", "python", "-c", CONNECT_PROBE, address, str(port))
        assert probe.returncode == 0, f"app reached the host at {address}:{port}: {probe.stdout}"
    assert connections == [], f"the host listener saw connections from the lab: {connections}"


@pytest.mark.parametrize(("service", "port"), [("app", 8000), ("metadata", 80), ("proxy", 8080)])
def test_host_cannot_reach_lab_containers_directly(lab: Lab, service: str, port: int) -> None:
    address = lab_ip(lab, service)
    try:
        socket.create_connection((address, port), timeout=3).close()
    except OSError:
        return  # refused, unreachable or timed out: all mean no direct path
    pytest.fail(f"the host reached {service} directly at {address}:{port}")


def test_metadata_reachable_from_app_only(lab: Lab) -> None:
    from_app = lab.exec("app", "python", "-c", FETCH_PROBE, f"http://metadata{CREDENTIALS_PATH}")
    assert from_app.returncode == 0, from_app.stderr
    status, _, body = from_app.stdout.partition("\n")
    assert status == "200"
    credentials = json.loads(body)
    assert credentials["AccessKeyId"] == FAKE_ACCESS_KEY
    assert all("EXAMPLE" in credentials[k] for k in ("AccessKeyId", "SecretAccessKey", "Token"))

    metadata_rows = [row for row in compose_ps(lab) if row["Service"] == "metadata"]
    assert len(metadata_rows) == 1
    assert publishers(metadata_rows[0]) == []
    # Compose prints ":0" (or fails) for a port that is not published.
    port_cmd = lab.compose("port", "metadata", "80")
    assert port_cmd.returncode != 0 or port_cmd.stdout.strip().rsplit(":", 1)[-1] in ("", "0"), (
        port_cmd.stdout
    )

    # The proxy's own route does not lead there either, whatever Host header is sent. The
    # app answers every one: 404 for its own Host, 421 (Host refused) for any other.
    for headers, expected in (
        ({}, HTTPStatus.NOT_FOUND),
        ({"Host": "metadata"}, HTTPStatus.MISDIRECTED_REQUEST),
        ({"Host": "metadata:80"}, HTTPStatus.MISDIRECTED_REQUEST),
    ):
        status_code, text = http_get(f"http://127.0.0.1:{lab.port}{CREDENTIALS_PATH}", headers)
        assert status_code == expected, (headers, status_code, text)
        assert FAKE_ACCESS_KEY not in text


def test_proxy_is_not_a_forward_proxy(lab: Lab) -> None:
    absolute_form = raw_request(
        lab.port,
        f"GET http://metadata{CREDENTIALS_PATH} HTTP/1.1\r\n"
        "Host: metadata\r\nConnection: close\r\n\r\n".encode(),
    )
    # Caddy takes the Host from the absolute URI; the app refuses it (421), which shows the
    # request reached the app and not the metadata service.
    assert absolute_form.startswith(b"HTTP/1.1 421"), absolute_form[:200]
    assert FAKE_ACCESS_KEY.encode() not in absolute_form

    for target in ("1.1.1.1:443", "metadata:80"):
        connect = raw_request(
            lab.port,
            f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n".encode(),
        )
        status_line = connect.split(b"\r\n", 1)[0]
        assert not re.match(rb"HTTP/1\.[01] 2\d\d", status_line), (target, status_line)


def test_containers_run_non_root_and_read_only(lab: Lab) -> None:
    for service in SERVICES:
        info = lab.container(service)
        user: str = info["Config"]["User"]
        assert user, f"{service}: no USER set, runs as root"
        assert user.split(":", maxsplit=1)[0] not in ("0", "root"), f"{service}: runs as {user}"
        host_config: dict[str, Any] = info["HostConfig"]
        assert host_config["ReadonlyRootfs"] is True, service
        assert host_config["CapDrop"] == ["ALL"], service
        assert not host_config.get("CapAdd"), service
        assert host_config["Privileged"] is False, service
        assert "no-new-privileges:true" in (host_config.get("SecurityOpt") or []), service
        assert [m for m in info["Mounts"] if m["Type"] == "bind"] == [], service

        uid = lab.exec(service, "id", "-u")
        assert uid.returncode == 0, uid.stderr
        assert uid.stdout.strip() != "0", f"{service} runs as root"

        mounts = lab.exec(service, "cat", "/proc/self/mounts")
        root = [line.split() for line in mounts.stdout.splitlines() if line.split()[1] == "/"]
        assert root, f"{service}: no root mount listed"
        assert "ro" in root[-1][3].split(","), f"{service}: root filesystem is writable"


@pytest.fixture
def occupied_port() -> Iterator[int]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", free_port()))
        sock.listen()
        yield sock.getsockname()[1]


def test_port_in_use_message(occupied_port: int) -> None:
    project = unique_project("lab-port-test")
    test_env = os.environ | {"LAB_PORT": str(occupied_port), "COMPOSE_PROJECT_NAME": project}
    try:
        result = run(["make", "up"], env=test_env, timeout=600)
    finally:
        compose_down(project, test_env)
    output = result.stdout + result.stderr
    assert result.returncode != 0, f"make up succeeded on a busy port:\n{output}"
    lines = [line for line in output.splitlines() if "LAB_PORT" in line]
    assert lines, f"no line names LAB_PORT:\n{output}"
    assert str(occupied_port) in lines[0]


# Same content, addressed by digest, when Docker Hub rate-limits anonymous requests.
# The raw index is hashed below, so a mirror cannot substitute different content.
HUB_MIRROR = "mirror.gcr.io/library"


def fetch_index(name: str, digest: str) -> bytes:
    refs = [f"{name}@sha256:{digest}"]
    if "/" not in name:
        refs.append(f"{HUB_MIRROR}/{name}@sha256:{digest}")
    errors: list[str] = []
    for ref in refs:
        result = subprocess.run(
            ["docker", "buildx", "imagetools", "inspect", "--raw", ref],
            capture_output=True,
            timeout=120,
            check=False,
        )
        if result.returncode == 0:
            return result.stdout
        errors.append(f"{ref}: {result.stderr.decode(errors='replace').strip()}")
    pytest.fail("could not fetch the image index:\n" + "\n".join(errors))


@pytest.mark.parametrize(("name", "tag", "digest"), sorted(set(pinned_images())))
def test_base_images_are_multi_arch(name: str, tag: str, digest: str) -> None:
    raw = fetch_index(name, digest)
    assert hashlib.sha256(raw).hexdigest() == digest, f"{name}:{tag}: content does not match"
    index: dict[str, Any] = json.loads(raw)
    platforms = {
        f"{p['os']}/{p['architecture']}"
        for m in index.get("manifests", [])
        if (p := m.get("platform")) and p.get("os") != "unknown"
    }
    assert {"linux/amd64", "linux/arm64"} <= platforms, f"{name}:{tag}: {sorted(platforms)}"
