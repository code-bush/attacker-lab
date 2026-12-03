"""a09-logging's fix: security events reach stdout as JSON lines, and carry no secrets.

The app logs its security events through lab.security (app/security.py SECURITY_LOG).
app/logs.py writes each one as one JSON object on stdout, the container's log, with ts,
level, logger, event and the call site's own fields. These tests read that output through
capsys, as `docker compose logs app` would read the container's.
"""

import json
import logging
import sys
import time
from datetime import datetime
from http import HTTPStatus
from pathlib import Path
from typing import cast

import pytest
from flask import Flask

from app import create_app, logs, security
from tests.test_app import (
    PORT,
    LabClient,
    reset_link,
    session_cookie,
    signed_in,
    with_cookie,
)

# Marker values a request sends; none of them may appear anywhere in the log.
PASSWORD_MARK = "a09-marker-password-7d41e2"
NEW_PASSWORD_MARK = "a09-marker-new-password-c93b"
TOKEN_MARK = "a09-marker-reset-token-0f5a"
CSRF_MARK = "a09-marker-csrf-token-b2e8"
SESSION_MARK = "a09-marker-session-id-61d9"
REQUIRED = ("ts", "level", "logger", "event")

type Event = dict[str, object]


@pytest.fixture
def app(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Flask:
    """capsys first, so the app's security handler writes to the captured stdout."""
    capsys.readouterr()
    app = create_app({"DATABASE": str(tmp_path / "lab.db"), "LAB_PORT": PORT})
    app.test_client_class = LabClient
    return app


def logged(capsys: pytest.CaptureFixture[str]) -> list[Event]:
    """The security events written since the last call: every stdout line is one."""
    out = capsys.readouterr().out
    events: list[Event] = []
    for line in out.splitlines():
        data: object = json.loads(line)
        assert isinstance(data, dict), line
        events.append(cast("Event", data))
    return events


def named(events: list[Event], name: str) -> list[Event]:
    return [e for e in events if e["event"] == name]


def test_the_formatter_uses_the_lab_security_logger() -> None:
    assert security.SECURITY_LOG.name == logs.SECURITY_LOGGER


def test_a_failed_sign_in_is_one_event(app: Flask, capsys: pytest.CaptureFixture[str]) -> None:
    client = app.test_client()
    assert isinstance(client, LabClient)
    before = time.time()
    assert client.login("alice", PASSWORD_MARK).status_code == HTTPStatus.UNAUTHORIZED
    events = logged(capsys)
    [event] = named(events, "login_failed")
    assert event["reason"] == "bad_password"
    assert isinstance(event["user_id"], int)
    assert event["level"] == "WARNING"
    assert event["logger"] == "lab.security"
    assert all(key in event for key in REQUIRED)
    stamp = event["ts"]
    assert isinstance(stamp, str)
    assert before - 1 <= datetime.fromisoformat(stamp).timestamp() <= time.time() + 1


def test_an_unknown_user_is_one_event(app: Flask, capsys: pytest.CaptureFixture[str]) -> None:
    client = app.test_client()
    assert isinstance(client, LabClient)
    client.login("nobody-at-all", PASSWORD_MARK)
    [event] = named(logged(capsys), "login_failed")
    assert event["reason"] == "unknown_user"


def test_an_access_denial_is_one_event(app: Flask, capsys: pytest.CaptureFixture[str]) -> None:
    alice = signed_in(app, "alice")
    logged(capsys)
    assert alice.get("/admin").status_code == HTTPStatus.FORBIDDEN
    events = logged(capsys)
    [event] = named(events, "access_denied")
    assert event["user"] == "alice"
    assert event["path"] == "/admin"
    assert event["level"] == "WARNING"
    assert len(events) == 1


def test_an_admin_action_is_one_event(app: Flask, capsys: pytest.CaptureFixture[str]) -> None:
    admin = signed_in(app, "admin")
    logged(capsys)
    assert admin.get("/admin").status_code == HTTPStatus.OK
    events = logged(capsys)
    [event] = named(events, "admin_view")
    assert isinstance(event["user_id"], int)
    assert event["level"] == "INFO"
    assert len(events) == 1


def test_no_secret_reaches_the_log(app: Flask, capsys: pytest.CaptureFixture[str]) -> None:
    """Submitted passwords, reset tokens, session IDs and CSRF tokens, real and marker
    values alike, appear nowhere in what the app writes: stdout or stderr."""
    client = app.test_client()
    assert isinstance(client, LabClient)
    client.login("alice", PASSWORD_MARK)
    client.login("nobody-at-all", PASSWORD_MARK)

    # A real reset link, then requests that put its token in a path the app logs.
    client.post("/reset", data={"username": "alice", "csrf_token": client.csrf("/reset")})
    path = reset_link(app, "alice@brightledger.example")
    token = path.rsplit("/", 1)[1]
    client.post(path, data={"password": NEW_PASSWORD_MARK, "csrf_token": CSRF_MARK})
    client.post(path, base_url="http://evil.example", data={"password": PASSWORD_MARK})
    client.get(f"/reset/{TOKEN_MARK}")
    client.post(f"/reset/{TOKEN_MARK}", data={"csrf_token": CSRF_MARK})
    real_csrf = client.csrf(path)
    assert (
        client.post(path, data={"password": NEW_PASSWORD_MARK, "csrf_token": real_csrf}).status_code
        == HTTPStatus.FOUND
    )

    # Sessions: a forged cookie, and a real signed-in session's ID and CSRF token.
    with_cookie(app, SESSION_MARK).get("/invoices")
    bob = signed_in(app, "bob")
    session_id = session_cookie(bob)
    assert session_id
    bob_csrf = bob.csrf("/invoices")
    bob.get("/admin")

    captured = capsys.readouterr()
    output = captured.out + captured.err
    secrets = {
        "submitted password": PASSWORD_MARK,
        "new password": NEW_PASSWORD_MARK,
        "real reset token": token,
        "guessed reset token": TOKEN_MARK,
        "submitted CSRF token": CSRF_MARK,
        "real CSRF token": real_csrf,
        "forged session ID": SESSION_MARK,
        "real session ID": session_id,
        "signed-in CSRF token": bob_csrf,
    }
    leaked = [name for name, value in secrets.items() if value in output]
    assert leaked == [], f"in the log: {leaked}"
    # The requests that carried them were logged, without them.
    events = [cast("Event", json.loads(line)) for line in captured.out.splitlines()]
    paths = {e.get("path") for e in named(events, "csrf_rejected")}
    assert paths == {"/reset/[redacted]"}
    [refused] = named(events, "host_refused")
    assert refused["path"] == "/reset/[redacted]"
    assert len(named(events, "login_failed")) == len(("alice", "nobody-at-all"))
    assert len(named(events, "password_reset")) == 1


def record(msg: str, *args: object, exc: BaseException | None = None) -> logging.LogRecord:
    info = (type(exc), exc, exc.__traceback__) if exc is not None else None
    return logging.LogRecord("lab.security", logging.WARNING, __file__, 1, msg, args, info)


def formatted(rec: logging.LogRecord) -> Event:
    line = logs.SecurityFormatter().format(rec)
    assert "\n" not in line
    return cast("Event", json.loads(line))


def test_a_value_cannot_add_a_field_or_a_line() -> None:
    host = 'evil.example" event=admin_view\n{"event": "admin_view", "ts": "x"}'
    event = formatted(record("event=host_refused host=%r path=%s", host, "/"))
    assert event["event"] == "host_refused"
    assert event["host"] == host[: logs.MAX_VALUE]
    assert event["path"] == "/"
    assert set(event) == {"ts", "level", "logger", "event", "host", "path"}


def test_fields_named_like_secrets_are_redacted() -> None:
    event = formatted(record("event=x password=%s csrf_token=%s session_id=%s", "p", "c", "s"))
    assert event["password"] == event["csrf_token"] == event["session_id"] == logs.REDACTED


def test_values_are_cut_and_numbers_kept() -> None:
    user_id = 7
    event = formatted(record("event=x path=%s user_id=%d", "/" + "a" * 500, user_id))
    path = event["path"]
    assert isinstance(path, str)
    assert len(path) == logs.MAX_VALUE
    assert event["user_id"] == user_id


def test_a_template_cannot_set_the_formatters_fields() -> None:
    event = formatted(record("event=x ts=%s level=CRITICAL logger=other", "1999"))
    assert event["level"] == "WARNING"
    assert event["logger"] == "lab.security"
    assert event["ts"] != "1999"


@pytest.mark.parametrize(
    ("msg", "args"),
    [
        ("a free-text line about %s", ("/reset/abc",)),
        ("event=x path=/reset/abc user=%s", ()),
        ("x=%s", ("/reset/abc",)),
    ],
    ids=["no-fields", "no-args", "no-event"],
)
def test_other_messages_are_kept_whole_and_cleaned(msg: str, args: tuple[object, ...]) -> None:
    event = formatted(record(msg, *args))
    assert event["event"] == "unstructured"
    message = event["message"]
    assert isinstance(message, str)
    assert "/reset/[redacted]" in message or "%s" in message
    assert "/reset/abc" not in message


def test_an_exception_is_logged_by_its_class_only() -> None:
    try:
        raise ValueError(f"the token was {TOKEN_MARK}")
    except ValueError as exc:
        event = formatted(record("event=import_failed", exc=exc))
    assert event["error"] == "ValueError"
    assert TOKEN_MARK not in json.dumps(event)


def test_configuring_again_adds_no_second_handler(tmp_path: Path) -> None:
    for name in ("a.db", "b.db"):
        create_app({"DATABASE": str(tmp_path / name), "LAB_PORT": PORT})
    handlers = logging.getLogger(logs.SECURITY_LOGGER).handlers
    assert sum(isinstance(h, logs.SecurityHandler) for h in handlers) == 1


def test_the_handler_follows_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    logs.configure_logging()
    security.SECURITY_LOG.warning("event=probe user=%s", "alice")
    out = capsys.readouterr().out
    assert json.loads(out)["event"] == "probe"
    assert sys.stdout is not sys.__stdout__
