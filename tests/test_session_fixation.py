"""a07-session-fixation's fix: sign-in issues a new session ID and deletes the old one.

test_session_id_changes_at_login comes from the base app (it was in tests/test_app.py
until the a07-session-fixation plant removed the rotation).
"""

from http import HTTPStatus
from pathlib import Path

import pytest
from flask import Flask

from app import create_app, seed, sessions
from tests.test_app import PORT, LabClient, database, session_cookie, with_cookie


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


def test_session_id_changes_at_login(client: LabClient) -> None:
    client.get("/login")
    before = session_cookie(client)
    assert before
    client.login("alice", seed.SEED_PASSWORDS["alice"])
    after = session_cookie(client)
    assert after
    assert after != before
    # The pre-login ID is gone on the server, not just replaced in this browser.
    assert with_cookie(client.application, before).get("/invoices").status_code == HTTPStatus.FOUND


def test_a_planted_session_id_is_not_signed_in_by_the_victim(app: Flask) -> None:
    """The exploit's story: the attacker's anonymous ID, used by the victim to sign in."""
    attacker = app.test_client()
    assert isinstance(attacker, LabClient)
    attacker.get("/login")
    planted = session_cookie(attacker)
    assert planted
    victim = with_cookie(app, planted)
    assert victim.login("alice", seed.SEED_PASSWORDS["alice"]).status_code == HTTPStatus.FOUND
    issued = session_cookie(victim)
    assert issued
    assert issued != planted
    # The old ID is invalid: the attacker is sent to sign in, and no row is left for it.
    response = attacker.get("/invoices")
    assert response.status_code == HTTPStatus.FOUND
    assert response.headers["Location"] == "/login"
    with database(app) as conn:
        hashes = {row["id_hash"] for row in conn.execute("SELECT id_hash FROM sessions")}
    assert sessions.id_hash(planted) not in hashes
    # The new ID works, for the victim and for nobody who held only the old one.
    page = victim.get("/invoices")
    assert page.status_code == HTTPStatus.OK
    assert "INV-1001" in page.get_data(as_text=True)
    assert with_cookie(app, issued).get("/invoices").status_code == HTTPStatus.OK


def test_nothing_from_before_sign_in_carries_over(app: Flask, client: LabClient) -> None:
    client.get("/login")
    before = client.csrf()
    client.login("alice", seed.SEED_PASSWORDS["alice"])
    assert client.csrf("/invoices") != before
    with database(app) as conn:
        rows = conn.execute("SELECT user_id FROM sessions").fetchall()
    # One session, the signed-in one: the anonymous row was deleted, not kept alongside.
    alice_id = 1 + [name for name, _, _ in seed.USERS].index("alice")
    assert [row["user_id"] for row in rows] == [alice_id]
