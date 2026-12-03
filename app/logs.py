"""The lab's logs: security events as JSON lines on stdout, everything else as text on stderr.

Both streams are the app container's log (`make logs`, `docker compose logs app`). Security
events are what the lab.security logger records: failed and successful sign-ins, access
denials, admin actions, CSRF and Host refusals, resets, imports, payments and plugins. Each
is one JSON object on one line, with at least:

    {"ts": "2026-12-03T07:31:51.184+00:00", "level": "WARNING", "logger": "lab.security",
     "event": "login_failed", "reason": "bad_password", "user_id": 1}

Call sites keep writing ``"event=<name> key=%s ..."`` with %-style arguments. The formatter
reads the key=value pairs from the message template and takes each value from the call's
arguments, so a value an attacker chose (a path, a Host header) stays one JSON string: it
can neither add a field nor start a new line (CWE-117).

A security log must not become a store of secrets (OWASP ASVS V7.1.1): fields named like a
secret are never written, a password reset path keeps its prefix but not its token, values
are cut to MAX_VALUE characters, and an exception is logged by its class name only.
"""

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import TextIO, override

SECURITY_LOGGER = "lab.security"
CONSOLE_FORMAT = "%(asctime)s %(name)s %(message)s"
# key=value in a message template; the value is a literal or a %-style placeholder.
FIELD = re.compile(r"(?P<key>[a-z_]+)=(?P<value>\S+)")
PLACEHOLDER = re.compile(r"%[-#0 +]*[0-9]*(?:\.[0-9]+)?[sdrfix]")
REDACTED = "[redacted]"
# Fields never written, whatever a call site passes in them.
SECRET_KEYS = frozenset(
    {"password", "new_password", "token", "csrf_token", "session", "session_id", "cookie"}
)
# A password reset link's path carries its token: keep the prefix, drop the token.
RESET_PATH = re.compile(r"/reset/[^/?#\s]+")
MAX_VALUE = 200
# Set by the formatter, never by a call site's template.
RESERVED = frozenset({"ts", "level", "logger"})

type Value = str | int | float | bool | None


def _clean(key: str, value: object) -> Value:
    if key in SECRET_KEYS:
        return REDACTED
    if value is None or isinstance(value, bool | int | float):
        return value
    text = RESET_PATH.sub("/reset/" + REDACTED, str(value))
    return text[:MAX_VALUE]


def event_fields(record: logging.LogRecord) -> dict[str, Value]:
    """The key=value pairs of the record's message template, values from its arguments.
    A template whose placeholders do not line up with its arguments is not split up: its
    text goes in "message" (cleaned like any value)."""
    template = str(record.msg)
    args = record.args if isinstance(record.args, tuple) else ()
    fields: dict[str, Value] = {}
    used = 0
    for match in FIELD.finditer(template):
        key, value = match["key"], match["value"]
        if not PLACEHOLDER.fullmatch(value):
            fields[key] = _clean(key, value)
            continue
        if used == len(args):
            return _unstructured(record)
        fields[key] = _clean(key, args[used])
        used += 1
    if used != len(args) or "event" not in fields:
        return _unstructured(record)
    return {k: v for k, v in fields.items() if k not in RESERVED}


def _unstructured(record: logging.LogRecord) -> dict[str, Value]:
    return {"event": "unstructured", "message": _clean("message", record.getMessage())}


class SecurityFormatter(logging.Formatter):
    """One JSON object per record: ts, level, logger, then the event's own fields."""

    @override
    def format(self, record: logging.LogRecord) -> str:
        stamp = datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds")
        entry: dict[str, Value] = {"ts": stamp, "level": record.levelname, "logger": record.name}
        entry |= event_fields(record)
        if record.exc_info and record.exc_info[0] is not None:
            entry["error"] = record.exc_info[0].__name__
        return json.dumps(entry, ensure_ascii=True, separators=(",", ":"))


class SecurityHandler(logging.StreamHandler[TextIO]):
    """Writes to sys.stdout as it is when the record is written."""

    def __init__(self) -> None:
        super().__init__(sys.stdout)
        self.setFormatter(SecurityFormatter())

    @override
    def emit(self, record: logging.LogRecord) -> None:
        # Handler.handle holds the handler's lock around emit.
        self.stream = sys.stdout
        super().emit(record)


def _not_security(record: logging.LogRecord) -> bool:
    return not record.name.startswith(SECURITY_LOGGER)


def configure_logging() -> None:
    """The console log on stderr, and the security log on stdout. Safe to call again: the
    security handler is added once."""
    console = logging.StreamHandler()
    # Security events have their own handler below; this keeps them from being written a
    # second time as plain text. They still reach the root logger, and any handler on it.
    console.addFilter(_not_security)
    logging.basicConfig(level=logging.INFO, format=CONSOLE_FORMAT, handlers=[console])
    security = logging.getLogger(SECURITY_LOGGER)
    security.setLevel(logging.INFO)
    if not any(isinstance(h, SecurityHandler) for h in security.handlers):
        security.addHandler(SecurityHandler())
