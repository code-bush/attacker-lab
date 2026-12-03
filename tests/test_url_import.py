"""a01-ssrf: the invoice import fetches only https from an allowlisted host, at a checked
public address, and never follows a redirect.

The resolver and the connection are replaced in every test: nothing here touches DNS or
the network.
"""

import http.client
import io
import ipaddress
import socket
import ssl
import time
from http import HTTPStatus
from pathlib import Path
from typing import Any

import pytest
from flask import Flask

from app import create_app, url_import
from app.url_import import ImportRefusedError, PinnedHTTPSConnection, embedded_ipv4, fetch
from app.views import IMPORT_FAILED
from tests.test_app import PORT, LabClient, signed_in

HOST = "invoices.example.com"
ALLOWED = frozenset({HOST})
# example.com's address in IANA's range: a public, global address, never contacted here.
PUBLIC = "93.184.215.14"
U_OCTET = 8  # RFC 6052: byte 8 (bits 64 to 71) never holds IPv4 bits
BUDGET = 5.0  # seconds a test gives the whole fetch
INVOICE = b'{"number": "EXT-1", "customer": "Example Ltd", "amount_cents": 1200}'


def http_response(status: str, headers: dict[str, str], body: bytes) -> bytes:
    head = "".join(f"{name}: {value}\r\n" for name, value in headers.items())
    return f"HTTP/1.1 {status}\r\n{head}\r\n".encode() + body


def ok(body: bytes = INVOICE) -> bytes:
    return http_response(
        "200 OK", {"Content-Type": "application/json", "Content-Length": str(len(body))}, body
    )


class FakeSocket:
    """Records what http.client sends and plays back a canned response, either as a file
    (makefile) or a few bytes per receive (recv_into). With ``drip`` set, each receive hands
    out one byte after that many seconds, and honours the timeout like a real socket."""

    def __init__(self, response: bytes, drip: float = 0.0) -> None:
        self.response = response
        self.stream = io.BytesIO(response)
        self.drip = drip
        self.timeout: float | None = None
        self.timeouts: list[float | None] = []
        self.sent = bytearray()
        self.closed = False
        self.handshakes = 0

    def settimeout(self, timeout: float | None) -> None:
        self.timeout = timeout
        self.timeouts.append(timeout)

    def do_handshake(self) -> None:
        self.handshakes += 1

    def sendall(self, data: bytes) -> None:
        self.sent += data

    def recv_into(self, buffer: memoryview, nbytes: int = 0) -> int:
        if self.drip:
            if self.timeout is not None and self.timeout < self.drip:
                time.sleep(self.timeout)
                raise TimeoutError("timed out")
            time.sleep(self.drip)
            chunk = self.stream.read(1)
        else:
            chunk = self.stream.read(nbytes or len(buffer))
        buffer[: len(chunk)] = chunk
        return len(chunk)

    def makefile(self, mode: str) -> io.BufferedReader:
        assert mode == "rb"
        return io.BufferedReader(io.BytesIO(self.response))

    def close(self) -> None:
        self.closed = True


class FakeConnection(http.client.HTTPConnection):
    """A connection whose socket is a FakeSocket: real http.client request and response
    handling, no network. HTTPS's default port, so Host carries no port, as with HTTPS."""

    default_port = url_import.HTTPS_PORT

    def __init__(self, host: str, address: str, response: bytes) -> None:
        super().__init__(host, url_import.HTTPS_PORT, timeout=url_import.TIMEOUT_SECONDS)
        self.address = address
        self.fake = FakeSocket(response)

    def connect(self) -> None:
        self.sock = self.fake


class Opener:
    """Stands in for PinnedHTTPSConnection and records every connection it makes."""

    def __init__(self, response: bytes) -> None:
        self.response = response
        self.made: list[FakeConnection] = []

    def __call__(self, host: str, address: str, deadline: float) -> FakeConnection:
        assert deadline > time.monotonic()
        conn = FakeConnection(host, address, self.response)
        self.made.append(conn)
        return conn


class Resolver:
    def __init__(self, *addresses: str) -> None:
        self.addresses = list(addresses)
        self.asked: list[tuple[str, int]] = []

    def __call__(self, host: str, port: int) -> list[str]:
        self.asked.append((host, port))
        return self.addresses


def never(*_args: object) -> Any:
    raise AssertionError("called, but the URL should have been refused before this")


def test_an_allowlisted_https_url_is_fetched() -> None:
    opener = Opener(ok())
    assert fetch(f"https://{HOST}/inv/42.json", ALLOWED, Resolver(PUBLIC), opener) == INVOICE
    (conn,) = opener.made
    assert conn.fake.sent.startswith(b"GET /inv/42.json HTTP/1.1\r\n")


@pytest.mark.parametrize(
    "url",
    [
        f"http://{HOST}/inv/42.json",
        f"HTTP://{HOST}/inv/42.json",
        f"ftp://{HOST}/inv/42.json",
        f"file:///{HOST}/etc/passwd",
        f"//{HOST}/inv/42.json",
        "http://metadata/latest/meta-data/iam/security-credentials/",
    ],
)
def test_anything_but_https_is_refused(url: str) -> None:
    with pytest.raises(ImportRefusedError):
        fetch(url, ALLOWED, never, never)


@pytest.mark.parametrize(
    "url",
    [
        "https://metadata/latest/meta-data/iam/security-credentials/",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/",
        "https://localhost/",
        "https://example.com/",
        "https://evil.example.com/",
        f"https://{HOST}.evil.example/",
        f"https://evil.example/{HOST}",
        f"https://{HOST}./inv/42.json",
        f"https://{HOST}@metadata/",
        f"https://user:pass@{HOST}/inv/42.json",
        f"https://{HOST}:8443/inv/42.json",
        f"https://{HOST}:80/inv/42.json",
        f"https://{HOST}:notaport/",
        "https:///inv/42.json",
        "",
    ],
)
def test_hosts_off_the_allowlist_are_refused(url: str) -> None:
    with pytest.raises(ImportRefusedError):
        fetch(url, ALLOWED, never, never)


def test_the_host_check_ignores_case_but_nothing_else() -> None:
    opener = Opener(ok())
    assert fetch("https://Invoices.Example.COM/x", ALLOWED, Resolver(PUBLIC), opener) == INVOICE


@pytest.mark.parametrize(
    "address",
    [
        "169.254.169.254",  # link-local: cloud metadata
        "127.0.0.1",  # loopback
        "10.0.0.5",  # private
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",  # shared address space (carrier-grade NAT): not global
        "0.0.0.0",  # unspecified
        "224.0.0.1",  # multicast
        "240.0.0.1",  # reserved
        "192.0.2.10",  # documentation range
        "::1",  # IPv6 loopback
        "::",  # IPv6 unspecified
        "fe80::1",  # IPv6 link-local
        "fe80::1%eth0",  # with a zone, as getaddrinfo returns it
        "fc00::1",  # unique local
        "ff02::1",  # IPv6 multicast
        "::ffff:127.0.0.1",  # IPv4-mapped loopback
        "::ffff:169.254.169.254",  # IPv4-mapped metadata
        "::ffff:10.0.0.5",  # IPv4-mapped private
        "::7f00:1",  # IPv4-compatible (deprecated) loopback
        "not-an-address",
    ],
)
def test_an_allowlisted_name_at_a_non_public_address_is_refused(address: str) -> None:
    with pytest.raises(ImportRefusedError):
        fetch(f"https://{HOST}/inv/42.json", ALLOWED, Resolver(address), never)


def teredo(server: str, client: str) -> str:
    """A Teredo address (2001::/32) for this server and client; the client is stored
    inverted (RFC 4380, section 4)."""
    value = (
        (0x20010000 << 96)
        | (int(ipaddress.IPv4Address(server)) << 64)
        | (~int(ipaddress.IPv4Address(client)) & 0xFFFFFFFF)
    )
    return str(ipaddress.IPv6Address(value))


def nat64_local(prefix_bits: int, v4: str) -> str:
    """v4 embedded in 64:ff9b:1::/48 under a /prefix_bits NAT64 prefix (RFC 6052, 2.2):
    the IPv4 bytes start right after the prefix and skip byte 8 (bits 64 to 71)."""
    data = bytearray(ipaddress.IPv6Address("64:ff9b:1::").packed)
    positions = [i for i in range(prefix_bits // 8, 16) if i != U_OCTET][:4]
    for position, byte in zip(positions, ipaddress.IPv4Address(v4).packed, strict=True):
        data[position] = byte
    return str(ipaddress.IPv6Address(bytes(data)))


def embeddings(v4: str) -> dict[str, str]:
    """v4 carried inside each IPv6 form that embeds an IPv4 address."""
    hexed = ipaddress.IPv4Address(v4).packed.hex()
    high, low = hexed[:4], hexed[4:]
    return {
        "mapped": f"::ffff:{v4}",
        "siit-translated": f"::ffff:0:{v4}",
        "nat64": f"64:ff9b::{v4}",
        "nat64-local-96": f"64:ff9b:1::{v4}",
        "nat64-local-48": nat64_local(48, v4),
        "nat64-local-56": nat64_local(56, v4),
        "nat64-local-64": nat64_local(64, v4),
        "6to4": f"2002:{high}:{low}::1",
        "teredo-client": teredo("93.184.215.14", v4),
        "teredo-server": teredo(v4, "93.184.215.14"),
        "compatible": f"::{v4}",
    }


EMBEDDED = [
    pytest.param(form, v4, address, id=f"{form}-{name}")
    for name, v4 in (("metadata", "169.254.169.254"), ("loopback", "127.0.0.1"))
    for form, address in embeddings(v4).items()
]


@pytest.mark.parametrize(("form", "v4", "address"), EMBEDDED)
def test_embedded_ipv4_is_unwrapped(form: str, v4: str, address: str) -> None:
    """The check looks at the IPv4 address inside, not at how Python happens to classify
    the IPv6 prefix around it."""
    assert ipaddress.IPv4Address(v4) in embedded_ipv4(ipaddress.IPv6Address(address)), form


@pytest.mark.parametrize(("form", "v4", "address"), EMBEDDED)
def test_an_ipv4_address_embedded_in_ipv6_is_refused(form: str, v4: str, address: str) -> None:
    with pytest.raises(ImportRefusedError):
        fetch(f"https://{HOST}/inv/42.json", ALLOWED, Resolver(address), never)


def test_a_plain_public_ipv6_address_carries_no_ipv4() -> None:
    public = ipaddress.IPv6Address("2606:2800:21f:cb07:6820:80da:af6b:8b2c")
    assert embedded_ipv4(public) == []
    assert url_import.is_public(str(public))


def test_one_bad_address_among_good_ones_is_enough_to_refuse() -> None:
    """A name that resolves to several addresses is refused if any one is not public: the
    connection could otherwise end up at that one."""
    with pytest.raises(ImportRefusedError):
        fetch(f"https://{HOST}/", ALLOWED, Resolver(PUBLIC, "127.0.0.1"), never)


def test_a_name_that_does_not_resolve_is_refused() -> None:
    def fails(host: str, port: int) -> list[str]:
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    with pytest.raises(ImportRefusedError):
        fetch(f"https://{HOST}/", ALLOWED, fails, never)
    with pytest.raises(ImportRefusedError):
        fetch(f"https://{HOST}/", ALLOWED, Resolver(), never)


def test_the_connection_goes_to_the_checked_address() -> None:
    """The name is resolved once, and the connection goes to that address, so a DNS answer
    that changes between the check and the fetch (DNS rebinding) changes nothing."""
    resolver = Resolver(PUBLIC)
    opener = Opener(ok())
    fetch(f"https://{HOST}/inv/42.json", ALLOWED, resolver, opener)
    assert resolver.asked == [(HOST, 443)]
    (conn,) = opener.made
    assert conn.address == PUBLIC
    assert conn.host == HOST
    assert b"\r\nHost: invoices.example.com\r\n" in conn.fake.sent


@pytest.mark.parametrize("status", ["301 Moved Permanently", "302 Found", "307 Temporary Redirect"])
def test_a_redirect_is_not_followed(status: str) -> None:
    redirect = http_response(
        status,
        {"Location": "http://169.254.169.254/latest/meta-data/", "Content-Length": "0"},
        b"",
    )
    opener = Opener(redirect)
    with pytest.raises(ImportRefusedError):
        fetch(f"https://{HOST}/inv/42.json", ALLOWED, Resolver(PUBLIC), opener)
    assert len(opener.made) == 1, "a second connection was made"


def test_an_error_status_is_refused() -> None:
    error = http_response("500 Internal Server Error", {"Content-Length": "4"}, b"oops")
    with pytest.raises(ImportRefusedError):
        fetch(f"https://{HOST}/", ALLOWED, Resolver(PUBLIC), Opener(error))


def test_the_size_cap_is_enforced() -> None:
    limit = url_import.MAX_BYTES
    exact = b"x" * limit
    assert fetch(f"https://{HOST}/", ALLOWED, Resolver(PUBLIC), Opener(ok(exact))) == exact
    with pytest.raises(ImportRefusedError):
        fetch(f"https://{HOST}/", ALLOWED, Resolver(PUBLIC), Opener(ok(exact + b"x")))
    # Without a Content-Length, so the cap is not just a header check.
    unsized = http_response("200 OK", {"Connection": "close"}, exact + b"x")
    with pytest.raises(ImportRefusedError):
        fetch(f"https://{HOST}/", ALLOWED, Resolver(PUBLIC), Opener(unsized))


@pytest.mark.parametrize("path", ["/ü.json", "/caf%C3%A9/\u00e9", "/a b", "/x\x00y", "/\x7f"])
def test_a_path_http_cannot_send_is_refused(path: str) -> None:
    with pytest.raises(ImportRefusedError):
        fetch(f"https://{HOST}{path}", ALLOWED, Resolver(PUBLIC), Opener(ok()))


def test_network_errors_become_a_refusal() -> None:
    def unreachable(host: str, address: str, deadline: float) -> http.client.HTTPConnection:
        raise OSError(101, "Network is unreachable")

    with pytest.raises(ImportRefusedError):
        fetch(f"https://{HOST}/", ALLOWED, Resolver(PUBLIC), unreachable)
    garbage = Opener(b"not http at all\r\n\r\n")
    with pytest.raises(ImportRefusedError):
        fetch(f"https://{HOST}/", ALLOWED, Resolver(PUBLIC), garbage)


# PinnedHTTPSConnection: TCP to the checked address, TLS and Host for the name.


@pytest.fixture
def pinned_network(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Replaces socket.create_connection and the TLS wrap, recording what each was given."""
    seen: dict[str, Any] = {"tls": FakeSocket(ok())}
    raw = object()

    def create_connection(address: tuple[str, int], timeout: float | None) -> object:
        seen["connect"] = (address, timeout)
        return raw

    def wrap_socket(
        sock: object, *, server_hostname: str, do_handshake_on_connect: bool = True
    ) -> FakeSocket:
        assert sock is raw
        seen["server_hostname"] = server_hostname
        seen["handshake_on_connect"] = do_handshake_on_connect
        tls: FakeSocket = seen["tls"]
        return tls

    monkeypatch.setattr(socket, "create_connection", create_connection)
    context = ssl.create_default_context()
    monkeypatch.setattr(context, "wrap_socket", wrap_socket)
    seen["context"] = context
    return seen


def test_pinned_connection_dials_the_address_and_verifies_the_name(
    pinned_network: dict[str, Any],
) -> None:
    deadline = time.monotonic() + BUDGET
    conn = PinnedHTTPSConnection(HOST, PUBLIC, deadline, context=pinned_network["context"])
    conn.request("GET", "/inv/42.json")
    response = conn.getresponse()
    assert response.status == HTTPStatus.OK
    assert response.read() == INVOICE
    conn.close()
    (address, timeout) = pinned_network["connect"]
    assert address == (PUBLIC, 443)
    assert 0 < timeout <= BUDGET
    assert pinned_network["server_hostname"] == HOST
    tls: FakeSocket = pinned_network["tls"]
    assert b"\r\nHost: invoices.example.com\r\n" in tls.sent
    # The handshake runs under the deadline too, and so does every receive.
    assert pinned_network["handshake_on_connect"] is False
    assert tls.handshakes == 1
    assert tls.timeouts
    assert all(t is not None and 0 < t <= BUDGET for t in tls.timeouts)
    assert tls.closed


def test_a_dribbling_server_cannot_hold_the_import_past_the_deadline(
    pinned_network: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A server that sends its headers one byte at a time, each byte inside any per-read
    timeout, is cut off at the deadline for the whole fetch."""
    monkeypatch.setattr(url_import, "TIMEOUT_SECONDS", 0.5)
    # 60 header bytes at 0.05 s each would take 3 s; the whole fetch has 0.5 s.
    slow = http_response("200 OK", {"X-Drip": "a" * 40, "Content-Length": "2"}, b"{}")
    pinned_network["tls"] = FakeSocket(slow, drip=0.05)
    context = pinned_network["context"]

    def opener(host: str, address: str, deadline: float) -> PinnedHTTPSConnection:
        return PinnedHTTPSConnection(host, address, deadline, context=context)

    started = time.monotonic()
    with pytest.raises(ImportRefusedError):
        fetch(f"https://{HOST}/inv/42.json", ALLOWED, Resolver(PUBLIC), opener)
    assert time.monotonic() - started < 1.0


def test_pinned_connection_verifies_certificates_by_default() -> None:
    conn = PinnedHTTPSConnection(HOST, PUBLIC, time.monotonic() + BUDGET)
    assert conn.tls_context.verify_mode == ssl.CERT_REQUIRED
    assert conn.tls_context.check_hostname


# The import page.


@pytest.fixture
def app(tmp_path: Path) -> Flask:
    app = create_app(
        {"DATABASE": str(tmp_path / "lab.db"), "LAB_PORT": PORT, "SECRET_KEY": b"t" * 32}
    )
    app.test_client_class = LabClient
    return app


def post_import(client: LabClient, url: str) -> tuple[int, str]:
    token = client.csrf("/invoices")
    response = client.post("/invoices/import", data={"url": url, "csrf_token": token})
    return response.status_code, response.get_data(as_text=True)


def test_the_allowlist_is_a_setting(app: Flask) -> None:
    assert app.config["IMPORT_ALLOWED_HOSTS"] == frozenset({HOST})


def test_the_page_shows_an_allowed_import(app: Flask, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(url_import, "resolve_host", Resolver(PUBLIC))
    monkeypatch.setattr(url_import, "PinnedHTTPSConnection", Opener(ok()))
    status, page = post_import(signed_in(app, "alice"), f"https://{HOST}/inv/42.json")
    assert status == HTTPStatus.OK
    assert "EXT-1" in page
    assert IMPORT_FAILED not in page


def test_the_metadata_service_is_refused_without_a_fetch(
    app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    # No name lookup and no connection of any kind, through this module or any other.
    monkeypatch.setattr(url_import, "resolve_host", never)
    monkeypatch.setattr(url_import, "PinnedHTTPSConnection", never)
    monkeypatch.setattr(socket, "getaddrinfo", never)
    monkeypatch.setattr(socket, "create_connection", never)
    url = "http://metadata/latest/meta-data/iam/security-credentials/lab-role"
    status, page = post_import(signed_in(app, "alice"), url)
    assert status == HTTPStatus.BAD_REQUEST
    assert IMPORT_FAILED in page
    assert '<pre class="imported">' not in page


def test_a_non_ascii_path_is_a_generic_400_not_a_500(
    app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(url_import, "resolve_host", Resolver(PUBLIC))
    monkeypatch.setattr(url_import, "PinnedHTTPSConnection", Opener(ok()))
    status, page = post_import(signed_in(app, "alice"), f"https://{HOST}/factures/é.json")
    assert status == HTTPStatus.BAD_REQUEST
    assert IMPORT_FAILED in page


def test_every_refusal_looks_the_same(app: Flask, monkeypatch: pytest.MonkeyPatch) -> None:
    """One generic answer: the page does not say which check failed, nor show any of what
    came back."""
    alice = signed_in(app, "alice")
    leaky = http_response(
        "302 Found", {"Location": "http://metadata/", "Content-Length": "6"}, b"secret"
    )
    cases = {
        "scheme": ("http://metadata/", Resolver(PUBLIC), Opener(ok())),
        "host": ("https://evil.example.com/", Resolver(PUBLIC), Opener(ok())),
        "address": (f"https://{HOST}/", Resolver("169.254.169.254"), Opener(ok())),
        "redirect": (f"https://{HOST}/", Resolver(PUBLIC), Opener(leaky)),
        "size": (
            f"https://{HOST}/",
            Resolver(PUBLIC),
            Opener(ok(b"x" * (url_import.MAX_BYTES + 1))),
        ),
    }
    pages: dict[str, str] = {}
    for name, (url, resolver, opener) in cases.items():
        monkeypatch.setattr(url_import, "resolve_host", resolver)
        monkeypatch.setattr(url_import, "PinnedHTTPSConnection", opener)
        status, page = post_import(alice, url)
        assert status == HTTPStatus.BAD_REQUEST, name
        assert IMPORT_FAILED in page, name
        assert "secret" not in page, name
        # The page repeats the URL the user typed; everything else must match.
        pages[name] = page.replace(url, "<url>")
    assert len(set(pages.values())) == 1, sorted(pages)
