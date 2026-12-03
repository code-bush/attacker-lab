"""Fetching an invoice from a URL without letting the URL reach anything it should not.

A server that fetches URLs for its users can be pointed at addresses only the server can
reach: a cloud metadata service, an admin port on localhost, the internal network. So the
import checks the URL, then the addresses its host resolves to, then fetches from exactly
the address it checked:

1. The scheme is https and the host is exactly one on the allowlist (the
   IMPORT_ALLOWED_HOSTS setting). No credentials in the URL, and no port but 443.
2. The host is resolved once. If ANY address it resolves to is not a public, global
   address (private, loopback, link-local, reserved, multicast, unspecified), the import
   is refused. An IPv6 address that carries an IPv4 address (IPv4-mapped, SIIT, NAT64,
   6to4, Teredo, IPv4-compatible) is unwrapped, and the IPv4 address inside must pass too.
3. The connection goes to the first checked address. TLS still verifies the certificate
   against the host's name (SNI and hostname check), and the Host header carries the
   name. A DNS answer that changes after the check (DNS rebinding) cannot redirect it.
4. Redirects are not followed: anything but 200 is refused. One deadline covers the
   whole fetch, connect, TLS handshake, headers and body alike, so a server that sends a
   byte at a time cannot hold a worker. A size cap bounds the body.

Every refusal is an ImportRefusedError. Its message is for the server's log; users see one
generic error whatever the reason.
"""

import http.client
import io
import ipaddress
import socket
import ssl
import time
import urllib.parse
from collections.abc import Buffer, Callable, Collection
from http import HTTPStatus

HTTPS_PORT = 443
TIMEOUT_SECONDS = 5.0
MAX_BYTES = 64 * 1024
CHUNK_BYTES = 8 * 1024

type Resolver = Callable[[str, int], list[str]]
# (host name, checked address, deadline) -> an unopened connection to that address. The
# deadline is a time.monotonic() value that the whole fetch must finish by.
type Opener = Callable[[str, str, float], http.client.HTTPConnection]

# IPv6 ranges that carry an IPv4 address in their last 32 bits.
SIIT_TRANSLATED = ipaddress.IPv6Network("::ffff:0:0:0/96")  # RFC 2765 IPv4-translated
NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")  # RFC 6052
IPV4_COMPATIBLE = ipaddress.IPv6Network("::/96")  # RFC 4291, deprecated
# RFC 8215 local-use NAT64. The operator picks the prefix length (/48 to /96), and RFC 6052
# section 2.2 places the IPv4 address differently for each, so every placement is checked.
NAT64_LOCAL_USE = ipaddress.IPv6Network("64:ff9b:1::/48")
NAT64_PREFIX_LENGTHS = (48, 56, 64, 96)
RFC6052_SKIPPED_BYTE = 8  # bits 64 to 71 are always zero, never part of the IPv4 address


class ImportRefusedError(Exception):
    """The URL was not fetched, or what came back was not accepted. The message says why,
    for the log only."""


def resolve_host(host: str, port: int) -> list[str]:
    """Every address the host resolves to, IPv4 and IPv6."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def nat64_ipv4(ip: ipaddress.IPv6Address, prefix_bits: int) -> ipaddress.IPv4Address:
    """The IPv4 address in ``ip`` under a NAT64 prefix of this length (RFC 6052, 2.2)."""
    data = ip.packed
    positions = [i for i in range(prefix_bits // 8, 16) if i != RFC6052_SKIPPED_BYTE][:4]
    return ipaddress.IPv4Address(bytes(data[i] for i in positions))


def embedded_ipv4(ip: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    """Every IPv4 address this IPv6 address carries, by any standard embedding."""
    found: list[ipaddress.IPv4Address] = []
    last32 = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if ip.ipv4_mapped is not None:  # ::ffff:a.b.c.d, also SIIT's ::ffff:0:0/96
        found.append(ip.ipv4_mapped)
    if ip in SIIT_TRANSLATED or ip in NAT64_WELL_KNOWN or ip in IPV4_COMPATIBLE:
        found.append(last32)
    if ip in NAT64_LOCAL_USE:
        found += [nat64_ipv4(ip, bits) for bits in NAT64_PREFIX_LENGTHS]
    if ip.sixtofour is not None:  # 2002:aabb:ccdd::/48
        found.append(ip.sixtofour)
    if ip.teredo is not None:  # 2001::/32: (server, client), the client un-inverted
        found += list(ip.teredo)
    return found


def is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return ip.is_global and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def is_public(address: str) -> bool:
    """True only for a global unicast address: not private, loopback, link-local,
    reserved, multicast or unspecified, and carrying no IPv4 address that is any of those."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    carried = embedded_ipv4(ip) if isinstance(ip, ipaddress.IPv6Address) else []
    return is_public_ip(ip) and all(is_public_ip(v4) for v4 in carried)


def time_left(deadline: float) -> float:
    """Seconds until the deadline. Past it, TimeoutError."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("the import's deadline has passed")
    return left


class DeadlineSocket:
    """A connected socket on which every send and receive gets only the time left before
    one deadline. A per-read timeout alone would let a server that sends one byte at a time
    keep a fetch going for as long as it likes.

    http.client uses sendall, makefile("rb") and close. As with a real socket, close waits
    for the readers that makefile handed out.
    """

    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self._sock = sock
        self._deadline = deadline
        self._readers = 0
        self._closing = False

    def sendall(self, data: Buffer) -> None:
        self._sock.settimeout(time_left(self._deadline))
        self._sock.sendall(data)

    def recv_into(self, buffer: Buffer) -> int:
        self._sock.settimeout(time_left(self._deadline))
        return self._sock.recv_into(buffer)

    def makefile(self, mode: str) -> io.BufferedReader:
        if mode != "rb":
            raise ValueError(f"only binary reads are supported, not {mode!r}")
        self._readers += 1
        return io.BufferedReader(_DeadlineReader(self))

    def reader_closed(self) -> None:
        self._readers -= 1
        if self._closing and self._readers == 0:
            self._sock.close()

    def close(self) -> None:
        self._closing = True
        if self._readers == 0:
            self._sock.close()


class _DeadlineReader(io.RawIOBase):
    def __init__(self, sock: DeadlineSocket) -> None:
        super().__init__()
        self._deadline_sock: DeadlineSocket | None = sock

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Buffer) -> int:
        if self._deadline_sock is None:
            raise ValueError("read from a closed reader")
        return self._deadline_sock.recv_into(buffer)

    def close(self) -> None:
        if self._deadline_sock is not None:
            sock, self._deadline_sock = self._deadline_sock, None
            sock.reader_closed()
        super().close()


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to ``host``, over a TCP connection to ``address``, an address already checked,
    all of it done by ``deadline`` (a time.monotonic() value).

    http.client would resolve ``host`` again when it connects; this connects to the
    checked address instead. The certificate is still verified against ``host`` (the
    default context requires a valid certificate and checks the name), SNI names ``host``,
    and http.client sends ``Host: host``.
    """

    def __init__(
        self, host: str, address: str, deadline: float, context: ssl.SSLContext | None = None
    ) -> None:
        self.tls_context = context if context is not None else ssl.create_default_context()
        super().__init__(host, HTTPS_PORT, timeout=time_left(deadline), context=self.tls_context)
        self.address = address
        self.deadline = deadline

    def connect(self) -> None:
        raw = socket.create_connection((self.address, self.port), time_left(self.deadline))
        try:
            tls = self.tls_context.wrap_socket(
                raw, server_hostname=self.host, do_handshake_on_connect=False
            )
            # The handshake's reads and writes share this one timeout (CPython's _ssl
            # counts it down across the whole handshake).
            tls.settimeout(time_left(self.deadline))
            tls.do_handshake()
        except BaseException:
            raw.close()
            raise
        self.sock = DeadlineSocket(tls, self.deadline)


def checked_target(url: str, allowed_hosts: Collection[str]) -> tuple[str, str]:
    """(host, request target) for an https URL on the allowlist. Refuses anything else."""
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ImportRefusedError("unparseable URL") from exc
    if parts.scheme != "https":
        raise ImportRefusedError("scheme is not https")
    if parts.username is not None or parts.password is not None:
        raise ImportRefusedError("credentials in the URL")
    if port not in (None, HTTPS_PORT):
        raise ImportRefusedError("port is not 443")
    host = parts.hostname
    if host is None or host not in allowed_hosts:
        raise ImportRefusedError("host is not on the allowlist")
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return host, target


def checked_address(host: str, resolver: Resolver) -> str:
    """The address to connect to, once every address the host resolves to is public."""
    try:
        addresses = resolver(host, HTTPS_PORT)
    except OSError as exc:
        raise ImportRefusedError("host does not resolve") from exc
    if not addresses:
        raise ImportRefusedError("host does not resolve")
    if not all(is_public(address) for address in addresses):
        raise ImportRefusedError("host resolves to a non-public address")
    return addresses[0]


def read_capped(response: http.client.HTTPResponse) -> bytes:
    """The body, refused if it is larger than MAX_BYTES."""
    body = bytearray()
    while chunk := response.read(CHUNK_BYTES):
        body += chunk
        if len(body) > MAX_BYTES:
            raise ImportRefusedError("response too large")
    return bytes(body)


def fetch(
    url: str,
    allowed_hosts: Collection[str],
    resolver: Resolver | None = None,
    opener: Opener | None = None,
) -> bytes:
    """The body at ``url``, if every check passes. Raises ImportRefusedError otherwise."""
    host, target = checked_target(url, allowed_hosts)
    address = checked_address(host, resolver or resolve_host)
    deadline = time.monotonic() + TIMEOUT_SECONDS
    try:
        conn = (opener or PinnedHTTPSConnection)(host, address, deadline)
        try:
            conn.request("GET", target, headers={"Accept": "application/json, text/plain"})
            response = conn.getresponse()
            if response.status != HTTPStatus.OK:
                # Includes every redirect: following one would need every check again.
                raise ImportRefusedError(f"HTTP status {response.status}")
            return read_capped(response)
        finally:
            conn.close()
    except (OSError, http.client.HTTPException, ValueError) as exc:
        # OSError: network errors and timeouts, the deadline included. HTTPException: a bad
        # response, or a path http.client refuses to send. ValueError: a path that is not
        # ASCII (UnicodeEncodeError) and other input http.client cannot put on the wire.
        raise ImportRefusedError(f"fetch failed: {type(exc).__name__}") from exc
