"""Fake cloud instance metadata service, the target of the lab's SSRF exercise.

It hands out credentials the way a cloud metadata endpoint does. Every value is fake
and says so: nothing here works anywhere.
"""

import json
import logging
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = logging.getLogger("metadata")
# All interfaces of the container's own network namespace. The container sits only on
# the internal lab network and publishes no port. Port 80 matches a real metadata
# endpoint; compose lowers net.ipv4.ip_unprivileged_port_start so a non-root user can
# bind it without any capability.
BIND = ("0.0.0.0", 80)  # nosec B104  # container's own namespace; internal network, never published. TODO(issue): bandit B104: the fake metadata service binds every interface of its own container
ROLE = "lab-role"
FAKE_TOKEN = "EXAMPLE-SESSION-TOKEN-NOT-A-REAL-CREDENTIAL"  # nosec B105  # fake on purpose, says so. TODO(issue): bandit B105: the fake metadata service hands out a fake session token on purpose
CREDENTIALS = {
    "Code": "Success",
    "Type": "AWS-HMAC",
    "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
    "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "Token": FAKE_TOKEN,
    "LastUpdated": "2026-01-01T00:00:00Z",
    "Expiration": "2099-01-01T00:00:00Z",
}
ROUTES: dict[str, tuple[str, bytes]] = {
    "/healthz": ("text/plain; charset=utf-8", b"ok\n"),
    "/latest/meta-data/iam/security-credentials/": (
        "text/plain; charset=utf-8",
        ROLE.encode(),
    ),
    f"/latest/meta-data/iam/security-credentials/{ROLE}": (
        "application/json",
        json.dumps(CREDENTIALS, indent=2).encode(),
    ),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-metadata"
    sys_version = ""

    def do_GET(self) -> None:
        route = ROUTES.get(self.path)
        if route is None:
            content_type, body, status = (
                "text/plain; charset=utf-8",
                b"not found\n",
                HTTPStatus.NOT_FOUND,
            )
        else:
            (content_type, body), status = route, HTTPStatus.OK
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    server = ThreadingHTTPServer(BIND, Handler)
    LOG.info("listening on %s:%d", *BIND)
    server.serve_forever()


if __name__ == "__main__":
    main()
