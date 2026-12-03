"""Statements (app/statements.py): who may read a user's statement.

Its owner, an admin, and a delegate whose link names the delegation the owner granted
them. The seed has one: alice lets bob read hers. Nobody has delegated to alice.
"""

import re
import sqlite3
from http import HTTPStatus
from pathlib import Path

import pytest
from flask import Flask

from app import create_app, seed
from tests.test_app import PORT, LabClient, database, signed_in

NUMBERS = re.compile(r'<td class="number">([^<]+)</td>')


@pytest.fixture
def app(tmp_path: Path) -> Flask:
    app = create_app({"DATABASE": str(tmp_path / "lab.db"), "LAB_PORT": PORT})
    app.test_client_class = LabClient
    return app


def delegation(flask_app: Flask, owner: str, delegate: str) -> int:
    with database(flask_app) as conn:
        row: sqlite3.Row = conn.execute(
            "SELECT d.id FROM delegations d JOIN users o ON o.id = d.owner_id"
            " JOIN users u ON u.id = d.delegate_id WHERE o.username = ? AND u.username = ?",
            (owner, delegate),
        ).fetchone()
    grant: int = row["id"]
    return grant


def numbers_of(owner: str) -> set[str]:
    return {number for who, number, *_ in seed.INVOICES if who == owner}


def shown(page: str) -> set[str]:
    return set(NUMBERS.findall(page))


@pytest.mark.parametrize("user", ["alice", "bob"])
def test_owners_read_their_own_statement(app: Flask, user: str) -> None:
    response = signed_in(app, user).get(f"/statements/{user}")
    assert response.status_code == HTTPStatus.OK
    assert shown(response.get_data(as_text=True)) == numbers_of(user)


def test_an_admin_reads_any_statement(app: Flask) -> None:
    admin = signed_in(app, "admin")
    for user in ("alice", "bob"):
        response = admin.get(f"/statements/{user}")
        assert response.status_code == HTTPStatus.OK
        assert shown(response.get_data(as_text=True)) == numbers_of(user)


def test_a_delegate_reads_with_the_grant_in_the_link(app: Flask) -> None:
    grant = delegation(app, "alice", "bob")
    bob = signed_in(app, "bob")
    own = bob.get("/statements/bob").get_data(as_text=True)
    assert f"/statements/alice?delegation={grant}" in own, "the shared link is not offered"
    response = bob.get(f"/statements/alice?delegation={grant}")
    assert response.status_code == HTTPStatus.OK
    assert shown(response.get_data(as_text=True)) == numbers_of("alice")


@pytest.mark.parametrize(
    "query", ["", "?delegation=", "?delegation=999", "?delegation=abc", "?delegation=-1"]
)
def test_no_grant_means_no_statement(app: Flask, query: str) -> None:
    response = signed_in(app, "alice").get(f"/statements/bob{query}")
    assert response.status_code == HTTPStatus.FORBIDDEN
    assert not shown(response.get_data(as_text=True))


def test_a_grant_works_only_for_its_own_owner_and_delegate(app: Flask) -> None:
    """alice's grant to bob does not open bob's statement to alice."""
    grant = delegation(app, "alice", "bob")
    response = signed_in(app, "alice").get(f"/statements/bob?delegation={grant}")
    assert response.status_code == HTTPStatus.FORBIDDEN


def test_an_unknown_user_is_refused_like_any_other(app: Flask) -> None:
    response = signed_in(app, "alice").get("/statements/nobody-at-all")
    assert response.status_code == HTTPStatus.FORBIDDEN


def test_statements_need_a_sign_in(app: Flask) -> None:
    response = app.test_client().get("/statements/alice")
    assert response.status_code == HTTPStatus.FOUND
    assert response.headers["Location"].endswith("/login")
