"""a07-reset-token's fix: unguessable reset tokens, stored hashed, single use, 15 minutes.

A token is secrets.token_urlsafe(32): 32 random bytes, nothing to do with the time. The
database keeps its SHA-256, so a leaked lab.db (make steal-db) holds no usable link.
Spending a token is one UPDATE ... RETURNING, so of two requests with the same token only
one wins (tests/test_app.py test_a_reset_token_works_once_under_concurrency).
"""

import hashlib
import re
import time
from http import HTTPStatus
from pathlib import Path

import pytest
from flask import Flask

from app import create_app, seed
from app.settings import setting_str
from app.views import RESET_TOKEN_SECONDS
from tests.test_app import PORT, RESET_LINK, LabClient, database, mail_for, reset_link

TOKEN_URLSAFE_32 = re.compile(r"[A-Za-z0-9_-]{43}")
ALICE = "alice@brightledger.example"
BOB = "bob@brightledger.example"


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


def ask_for_reset(client: LabClient, username: str) -> None:
    response = client.post(
        "/reset", data={"username": username, "csrf_token": client.csrf("/reset")}
    )
    assert response.status_code == HTTPStatus.FOUND


def token_of(path: str) -> str:
    return path.rsplit("/", 1)[1]


def test_tokens_are_random_not_the_time(app: Flask, client: LabClient) -> None:
    asked = 3
    before = int(time.time())
    for _ in range(asked):
        ask_for_reset(client, "bob")
    after = int(time.time())
    tokens = [token_of(m[1]) for b in mail_for(app, BOB) if (m := RESET_LINK.search(b))]
    assert len(set(tokens)) == asked
    for token in tokens:
        assert TOKEN_URLSAFE_32.fullmatch(token), token
        assert not token.isdigit()
    # The exploit's guesses: every second around the requests.
    for second in range(before - 3, after + 4):
        assert client.get(f"/reset/{second}").status_code == HTTPStatus.NOT_FOUND


def test_tokens_are_stored_hashed(app: Flask, client: LabClient) -> None:
    ask_for_reset(client, "alice")
    token = token_of(reset_link(app, ALICE))
    with database(app) as conn:
        stored = conn.execute("SELECT token_hash FROM password_resets").fetchone()["token_hash"]
        dump = "\n".join(conn.iterdump())
    assert stored == hashlib.sha256(token.encode()).hexdigest()
    assert token not in dump, "a leaked lab.db holds the token"
    assert Path(setting_str(app, "DATABASE")).read_bytes().find(token.encode()) == -1


def test_a_token_works_once(app: Flask, client: LabClient) -> None:
    ask_for_reset(client, "alice")
    path = reset_link(app, ALICE)
    token = client.csrf(path)
    assert (
        client.post(path, data={"password": "lab-first-change", "csrf_token": token}).status_code
        == HTTPStatus.FOUND
    )
    assert client.get(path).status_code == HTTPStatus.NOT_FOUND
    again = client.post(
        path, data={"password": "lab-second-change", "csrf_token": client.csrf("/reset")}
    )
    assert again.status_code == HTTPStatus.NOT_FOUND
    assert client.login("alice", "lab-first-change").status_code == HTTPStatus.FOUND


def test_a_token_expires_after_15_minutes(app: Flask, client: LabClient) -> None:
    assert RESET_TOKEN_SECONDS == 15 * 60
    ask_for_reset(client, "alice")
    path = reset_link(app, ALICE)
    csrf = client.csrf(path)
    with database(app) as conn:
        conn.execute(
            "UPDATE password_resets SET expires_at = expires_at - ?", (RESET_TOKEN_SECONDS,)
        )
    assert client.get(path).status_code == HTTPStatus.NOT_FOUND
    response = client.post(path, data={"password": "lab-too-late", "csrf_token": csrf})
    assert response.status_code == HTTPStatus.NOT_FOUND
    assert client.login("alice", seed.SEED_PASSWORDS["alice"]).status_code == HTTPStatus.FOUND


def test_resets_in_the_same_second_each_reset_their_own_account(
    app: Flask, client: LabClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now)
    ask_for_reset(client, "alice")
    ask_for_reset(client, "bob")
    monkeypatch.undo()
    alice_path, bob_path = reset_link(app, ALICE), reset_link(app, BOB)
    assert alice_path != bob_path
    response = client.post(
        bob_path, data={"password": "lab-bob-new", "csrf_token": client.csrf(bob_path)}
    )
    assert response.status_code == HTTPStatus.FOUND
    assert client.login("bob", "lab-bob-new").status_code == HTTPStatus.FOUND
    assert client.login("alice", seed.SEED_PASSWORDS["alice"]).status_code == HTTPStatus.FOUND
    assert client.get(alice_path).status_code == HTTPStatus.OK, "bob's reset spent alice's link"
