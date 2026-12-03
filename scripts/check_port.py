"""Fail early, with a clear message, when the lab's port on 127.0.0.1 is taken.

Usage: python3 scripts/check_port.py PORT
"""

import errno
import logging
import socket
import sys

LOG = logging.getLogger("check_port")
EXIT_FREE = 0
EXIT_BUSY = 1
EXIT_USAGE = 2
MAX_PORT = 65535


def port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError as exc:
            if exc.errno in (errno.EADDRINUSE, errno.EACCES):
                return False
            raise
    return True


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    args = argv[1:]
    if len(args) != 1 or not args[0].isdigit() or not 0 < int(args[0]) <= MAX_PORT:
        LOG.error("LAB_PORT must be a TCP port number from 1 to %d, got %r", MAX_PORT, args)
        return EXIT_USAGE
    port = int(args[0])
    if not port_is_free(port):
        LOG.error(
            "LAB_PORT %d is already in use on 127.0.0.1. Stop whatever uses it, "
            "or pick another port: make up LAB_PORT=8089",
            port,
        )
        return EXIT_BUSY
    return EXIT_FREE


if __name__ == "__main__":
    sys.exit(main(sys.argv))
