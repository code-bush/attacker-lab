"""a07-lockout's fix: per-account and per-client sign-in limits, with a Retry-After.

The per-account lock and its parallel-guess tests come from the base app (they were in
tests/test_app.py until the a07-lockout plant removed the lock). The per-client limit is
keyed on the client address as the proxy reports it; ProxyFix trusts one X-Forwarded-For
hop, the proxy's, so a client cannot choose its own key.
"""

import ast
import ipaddress
import json
import logging
import math
import threading
from collections.abc import Iterator
from http import HTTPStatus
from pathlib import Path

import httpx
import pytest
from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.test import TestResponse

from app import create_app, seed
from app.settings import (
    CLIENT_WINDOW_SECONDS,
    LOCKOUT_SECONDS,
    MAX_CLIENT_FAILURES,
    MAX_FAILED_LOGINS,
)
from app.views import LOGIN_FAILED, LOGIN_THROTTLED
from tests.conftest import REPO, Lab, unlock_sign_ins
from tests.test_app import CSRF, PORT, LabClient, concurrently, database
from tests.test_exploits import module_constant

A07_LOCKOUT = REPO / "exploits" / "a07-lockout.py"
THROTTLED_TEXT = "Too many failed sign-ins"
# The proxy's address as the app sees it in X-Forwarded-For, and another client's.
READER = "172.20.0.1"
OTHER_READER = "172.20.0.9"


@pytest.fixture
def app(tmp_path: Path) -> Flask:
    app = create_app({"DATABASE": str(tmp_path / "lab.db"), "LAB_PORT": PORT})
    app.test_client_class = LabClient
    return app


@pytest.fixture
def client(app: Flask) -> LabClient:
    client = app.test_client()
    assert isinstance(client, LabClient)
    return client


def attempt(client: LabClient, username: str, password: str, forwarded: str) -> TestResponse:
    """A sign-in as the proxy forwards it: X-Forwarded-For ends with the client address."""
    token = client.csrf()
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": token},
        headers={"X-Forwarded-For": forwarded},
    )


def is_throttled(response: TestResponse) -> bool:
    return (
        response.status_code == HTTPStatus.TOO_MANY_REQUESTS
        and THROTTLED_TEXT in response.get_data(as_text=True)
    )


def is_failed(response: TestResponse) -> bool:
    return response.status_code == HTTPStatus.UNAUTHORIZED and LOGIN_FAILED in response.get_data(
        as_text=True
    )


def test_limits_are_settings_and_the_per_client_one_is_wider() -> None:
    assert 0 < MAX_FAILED_LOGINS < MAX_CLIENT_FAILURES
    assert LOCKOUT_SECONDS > 0
    assert CLIENT_WINDOW_SECONDS > 0
    assert THROTTLED_TEXT in LOGIN_THROTTLED


def test_the_exploit_guesses_past_every_limit_and_knows_the_answer() -> None:
    guesses = module_constant(A07_LOCKOUT, "GUESSES")
    assert isinstance(guesses, int)
    assert guesses > MAX_CLIENT_FAILURES
    assert guesses > MAX_FAILED_LOGINS
    throttled = module_constant(A07_LOCKOUT, "THROTTLED")
    assert isinstance(throttled, str)
    assert throttled in LOGIN_THROTTLED


# Per account (from the base app).


def test_account_locks_after_repeated_failures(app: Flask, client: LabClient) -> None:
    for _ in range(MAX_FAILED_LOGINS):
        assert client.login("bob", "wrong-guess").status_code == HTTPStatus.UNAUTHORIZED
    assert client.login("bob", seed.SEED_PASSWORDS["bob"]).status_code == HTTPStatus.UNAUTHORIZED
    with database(app) as conn:
        row = conn.execute("SELECT locked_until FROM users WHERE username = 'bob'").fetchone()
    assert row["locked_until"] is not None


def test_a_locked_account_answers_like_a_wrong_password(client: LabClient) -> None:
    """The lock says nothing an unknown username would not: no account enumeration."""
    for _ in range(MAX_FAILED_LOGINS):
        client.login("bob", "wrong-guess")
    locked = client.login("bob", seed.SEED_PASSWORDS["bob"])
    unknown = client.login("nobody-here", "wrong-guess")
    assert is_failed(locked)
    assert is_failed(unknown)
    assert "Retry-After" not in locked.headers


def test_parallel_guesses_share_one_lockout(app: Flask, caplog: pytest.LogCaptureFixture) -> None:
    def guess(barrier: threading.Barrier) -> int:
        own = app.test_client()
        assert isinstance(own, LabClient)
        token = own.csrf()
        barrier.wait()
        data = {"username": "bob", "password": "wrong-guess", "csrf_token": token}
        return own.post("/login", data=data).status_code

    with caplog.at_level(logging.WARNING, logger="lab.security"):
        statuses = set(concurrently(3 * MAX_FAILED_LOGINS, guess))
    # All from one address: past MAX_CLIENT_FAILURES the per-client limit answers too.
    assert statuses <= {HTTPStatus.UNAUTHORIZED, HTTPStatus.TOO_MANY_REQUESTS}
    checked = [r for r in caplog.records if "reason=bad_password" in r.getMessage()]
    assert 1 <= len(checked) <= MAX_FAILED_LOGINS, f"{len(checked)} passwords were checked"
    with database(app) as conn:
        conn.execute("DELETE FROM login_clients")
    bob = app.test_client()
    assert isinstance(bob, LabClient)
    assert bob.login("bob", seed.SEED_PASSWORDS["bob"]).status_code == HTTPStatus.UNAUTHORIZED


# Per client.


def test_per_client_limit_spans_usernames(app: Flask, client: LabClient) -> None:
    """Spraying: a few guesses at each of several accounts, none of them reaching the
    per-account limit, still runs into the per-client one."""
    names = ["alice", "bob", "admin", "nobody-here"]
    sprayed = [names[i % len(names)] for i in range(MAX_CLIENT_FAILURES)]
    assert max(sprayed.count(n) for n in names) < MAX_FAILED_LOGINS
    for name in sprayed:
        assert is_failed(attempt(client, name, "wrong-guess", READER)), name
    refused = attempt(client, "alice", seed.SEED_PASSWORDS["alice"], READER)
    assert is_throttled(refused)
    retry = int(refused.headers["Retry-After"])
    assert 0 < retry <= CLIENT_WINDOW_SECONDS
    assert f"{math.ceil(retry / 60)} minute" in refused.get_data(as_text=True)
    with database(app) as conn:
        locked = conn.execute("SELECT COUNT(*) FROM users WHERE locked_until IS NOT NULL")
        assert locked.fetchone()[0] == 0, "spraying below the per-account limit locked someone"


def test_another_client_is_not_throttled(client: LabClient) -> None:
    for _ in range(MAX_CLIENT_FAILURES):
        attempt(client, "nobody-here", "wrong-guess", READER)
    assert is_throttled(attempt(client, "alice", seed.SEED_PASSWORDS["alice"], READER))
    other = attempt(client, "alice", seed.SEED_PASSWORDS["alice"], OTHER_READER)
    assert other.status_code == HTTPStatus.FOUND


@pytest.mark.parametrize(
    "spoofed",
    [
        "203.0.113.{n}, " + READER,  # the client's own header, with the proxy's hop appended
        "203.0.113.{n},203.0.113.7, " + READER,
        "unknown, " + READER,
    ],
)
def test_a_spoofed_x_forwarded_for_does_not_change_the_key(client: LabClient, spoofed: str) -> None:
    """Only the last hop, the one the proxy adds, is trusted: a different made-up address
    on every guess still counts against the same client."""
    for n in range(MAX_CLIENT_FAILURES):
        assert is_failed(attempt(client, "nobody-here", "wrong-guess", spoofed.format(n=n)))
    assert is_throttled(attempt(client, "nobody-here", "wrong-guess", spoofed.format(n=99)))


def test_proxy_fix_trusts_exactly_one_hop_and_nothing_else(app: Flask) -> None:
    middleware = app.wsgi_app
    assert isinstance(middleware, ProxyFix)
    assert (middleware.x_for, middleware.x_proto, middleware.x_host) == (1, 0, 0)
    assert (middleware.x_port, middleware.x_prefix) == (0, 0)


def test_a_successful_sign_in_does_not_use_up_the_limit(client: LabClient) -> None:
    for _ in range(2 * MAX_CLIENT_FAILURES):
        response = attempt(client, "alice", seed.SEED_PASSWORDS["alice"], READER)
        assert response.status_code == HTTPStatus.FOUND


def test_successes_do_not_buy_more_guesses(client: LabClient) -> None:
    """An attacker who signs in to their own account between guesses gets no extra ones."""
    for _ in range(MAX_CLIENT_FAILURES):
        attempt(client, "bob", "wrong-guess", READER)
        attempt(client, "alice", seed.SEED_PASSWORDS["alice"], READER)
    assert is_throttled(attempt(client, "alice", seed.SEED_PASSWORDS["alice"], READER))


def test_limits_reset_after_the_window(app: Flask, client: LabClient) -> None:
    for _ in range(MAX_FAILED_LOGINS):
        attempt(client, "bob", "wrong-guess", READER)
    for _ in range(MAX_CLIENT_FAILURES - MAX_FAILED_LOGINS):
        attempt(client, "nobody-here", "wrong-guess", READER)
    assert is_throttled(attempt(client, "bob", seed.SEED_PASSWORDS["bob"], READER))
    with database(app) as conn:
        conn.execute(
            "UPDATE login_clients SET window_start = window_start - ?", (CLIENT_WINDOW_SECONDS,)
        )
    # The client may try again; bob is still locked, so the right password still fails.
    assert is_failed(attempt(client, "bob", seed.SEED_PASSWORDS["bob"], READER))
    with database(app) as conn:
        conn.execute("UPDATE users SET locked_until = locked_until - ?", (LOCKOUT_SECONDS,))
    assert attempt(client, "bob", seed.SEED_PASSWORDS["bob"], READER).status_code == (
        HTTPStatus.FOUND
    )
    with database(app) as conn:
        row = conn.execute("SELECT attempts FROM login_clients").fetchone()
    assert row["attempts"] <= 1, "the new window did not start counting afresh"


def test_throttled_attempts_are_not_checked(
    client: LabClient, caplog: pytest.LogCaptureFixture
) -> None:
    for _ in range(MAX_CLIENT_FAILURES):
        attempt(client, "nobody-here", "wrong-guess", READER)
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="lab.security"):
        assert is_throttled(attempt(client, "alice", seed.SEED_PASSWORDS["alice"], READER))
    events = [r.getMessage() for r in caplog.records]
    assert "event=login_throttled" in events
    assert not any("login_ok" in e or "login_failed" in e for e in events)


# Through the real stack: proxy, ProxyFix and waitress's threads.


def stack_attempt(base_url: str, username: str, password: str, **headers: str) -> httpx.Response:
    with httpx.Client(base_url=base_url, timeout=30) as client:
        match = CSRF.search(client.get("/login").text)
        assert match
        data = {"username": username, "password": password, "csrf_token": match[1]}
        return client.post("/login", data=data, headers=headers)


@pytest.fixture
def sign_ins_unlocked_afterwards(lab: Lab) -> Iterator[None]:
    yield
    unlock_sign_ins(lab)


# Run in the app container: whether bob's account is locked right now, read from the
# database.
BOB_LOCKED = (
    "import sqlite3, sys, time; c = sqlite3.connect('/data/lab.db');"
    " until = c.execute(\"SELECT locked_until FROM users WHERE username = 'bob'\").fetchone()[0];"
    " sys.exit(0 if until is not None and until > time.time() else 1)"
)


def bob_is_locked(lab: Lab) -> bool:
    result = lab.exec("app", "python", "-c", BOB_LOCKED)
    assert result.returncode in {0, 1}, result.stderr
    return result.returncode == 0


BOB_ID = 1 + [name for name, _, _ in seed.USERS].index("bob")


def checked_passwords(lab: Lab) -> int:
    """How many of bob's passwords the app has checked, by its security log: one JSON
    line per event on the container's stdout (app/logs.py, the a09-logging fix)."""
    logs = lab.compose("logs", "--no-log-prefix", "app", check=True).stdout
    checked = 0
    for line in logs.splitlines():
        if not line.startswith("{"):
            continue  # plain-text records from stderr
        event: dict[str, object] = json.loads(line)
        if (event.get("event"), event.get("reason"), event.get("user_id")) == (
            "login_failed",
            "bad_password",
            BOB_ID,
        ):
            checked += 1
    return checked


@pytest.mark.docker
@pytest.mark.usefixtures("sign_ins_unlocked_afterwards")
def test_stack_parallel_guesses_share_one_lockout(lab: Lab) -> None:
    """Through the proxy and waitress's threads: more parallel guesses than the limit."""
    base_url = f"http://127.0.0.1:{lab.port}"

    def guess(barrier: threading.Barrier) -> int:
        with httpx.Client(base_url=base_url, timeout=30) as client:
            match = CSRF.search(client.get("/login").text)
            assert match
            barrier.wait()
            data = {"username": "bob", "password": "wrong-guess", "csrf_token": match[1]}
            return client.post("/login", data=data).status_code

    # The lab is shared: start from an unlocked bob (a07-lockout's exploit has already
    # guessed at bob on this lab).
    unlock_sign_ins(lab)
    assert not bob_is_locked(lab)
    # Count only the checks this test causes.
    before = checked_passwords(lab)
    statuses = set(concurrently(4 * MAX_FAILED_LOGINS, guess))
    assert statuses <= {HTTPStatus.UNAUTHORIZED, HTTPStatus.TOO_MANY_REQUESTS}
    assert bob_is_locked(lab), "more parallel guesses than the limit, and bob is not locked"
    right = stack_attempt(base_url, "bob", seed.SEED_PASSWORDS["bob"])
    assert right.status_code in {HTTPStatus.UNAUTHORIZED, HTTPStatus.TOO_MANY_REQUESTS}

    checked = checked_passwords(lab) - before
    assert 1 <= checked <= MAX_FAILED_LOGINS, f"{checked} passwords were checked"


@pytest.mark.docker
@pytest.mark.usefixtures("sign_ins_unlocked_afterwards")
def test_stack_spoofed_x_forwarded_for_is_not_the_key(lab: Lab) -> None:
    """A reader who makes up X-Forwarded-For on every guess is still one client: the proxy
    sets the header and the app trusts only its hop."""
    base_url = f"http://127.0.0.1:{lab.port}"
    unlock_sign_ins(lab)
    answers = [
        stack_attempt(
            base_url, "nobody-here", "wrong-guess", **{"X-Forwarded-For": f"203.0.113.{n}"}
        )
        for n in range(MAX_CLIENT_FAILURES + 1)
    ]
    assert all(r.status_code == HTTPStatus.UNAUTHORIZED for r in answers[:-1])
    assert answers[-1].status_code == HTTPStatus.TOO_MANY_REQUESTS
    assert THROTTLED_TEXT in answers[-1].text
    assert int(answers[-1].headers["Retry-After"]) > 0
    keys = lab.exec(
        "app",
        "python",
        "-c",
        "import sqlite3; c = sqlite3.connect('file:/data/lab.db?mode=ro', uri=True);"
        " print([r[0] for r in c.execute('SELECT client FROM login_clients')])",
    )
    assert keys.returncode == 0, keys.stderr
    clients = [ipaddress.ip_address(k) for k in ast.literal_eval(keys.stdout)]
    assert clients, keys.stdout
    # Not a made-up address, and not the proxy's own address on the lab network either
    # (which is what the app would see if the forwarded header were dropped): the address
    # the proxy took the connection from.
    lab_subnet = ipaddress.ip_network(lab.network("lab")["IPAM"]["Config"][0]["Subnet"])
    for client in clients:
        assert client not in ipaddress.ip_network("203.0.113.0/24"), clients
        assert client not in lab_subnet, f"{client} is on the lab network: no forwarded address"
