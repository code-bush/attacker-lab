"""Placeholder lab app: answers /healthz until the real app replaces it."""

import logging
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = logging.getLogger("app")
# All interfaces of the container's own network namespace. The container sits only on
# the internal lab network, and only the proxy publishes a port, on 127.0.0.1.
BIND = ("0.0.0.0", 8000)  # nosec B104  # container's own namespace; only on the internal lab network


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-app"
    sys_version = ""

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send(HTTPStatus.OK, b"ok\n")
        else:
            self._send(HTTPStatus.NOT_FOUND, b"not found\n")

    def _send(self, status: HTTPStatus, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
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
