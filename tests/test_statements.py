"""Statements (app/statements.py): who may read a user's statement.

Its owner, an admin, and a delegate whose link names the delegation the owner granted
them. The seed has one: alice lets bob read hers. Nobody has delegated to alice.

a10-fail-open's fix: the check fails closed. A delegation ID that SQLite cannot hold is
refused before the query, and an error in the lookup refuses too; both are logged.
"""

import logging
import re
import sqlite3
from http import HTTPStatus
from pathlib import Path

import pytest
from flask import Flask

from app import create_app, seed, statements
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


def events(caplog: pytest.LogCaptureFixture, name: str) -> list[str]:
    return [r.getMessage() for r in caplog.records if f"event={name} " in r.getMessage()]


@pytest.mark.parametrize(
    "raw",
    [
        str(2**64),  # the exploit's: sqlite3 cannot bind it
        str(2**63),  # one past SQLite's largest integer
        "9" * 400,
        "0",
        "007",
        "1.0",
        " 1",
        "1e3",
        "\u0661",  # ARABIC-INDIC DIGIT ONE: a digit, but not an ASCII one
    ],
)
def test_an_id_sqlite_cannot_hold_is_refused_before_the_query(
    app: Flask, caplog: pytest.LogCaptureFixture, raw: str
) -> None:
    """The induced error: refused and logged by length before the lookup, so no lookup
    error is logged."""
    alice = signed_in(app, "alice")
    with caplog.at_level(logging.WARNING, logger="lab.security"):
        response = alice.get("/statements/bob", query_string={"delegation": raw})
    assert response.status_code == HTTPStatus.FORBIDDEN
    assert not shown(response.get_data(as_text=True))
    [refused] = events(caplog, "delegation_refused")
    assert "reason=malformed_id" in refused
    assert f"length={len(raw)}" in refused
    assert not events(caplog, "permission_check_failed")
    assert len(events(caplog, "access_denied")) == 1


def test_the_largest_id_sqlite_holds_is_looked_up(app: Flask) -> None:
    """A well-formed ID with no grant behind it is a missing grant: 403, no error."""
    response = signed_in(app, "alice").get(f"/statements/bob?delegation={statements.MAX_ID}")
    assert response.status_code == HTTPStatus.FORBIDDEN


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("1", 1),
        (str(2**63 - 1), 2**63 - 1),
        (str(2**63), None),
        (str(2**64), None),
        ("", None),
        ("0", None),
        ("01", None),
        ("-1", None),
        ("+1", None),
        ("\u0661", None),
    ],
)
def test_delegation_ids(raw: str, expected: int | None) -> None:
    assert statements.delegation_id(raw) == expected


def test_an_error_in_the_lookup_refuses_even_a_real_grant(
    app: Flask, caplog: pytest.LogCaptureFixture
) -> None:
    """Fail closed: with the delegations table gone (a lab whose database predates it),
    bob's real grant no longer opens alice's statement. The error is logged by class name,
    and the page says nothing about it."""
    grant = delegation(app, "alice", "bob")
    with database(app) as conn:
        conn.execute("DROP TABLE delegations")
    bob = signed_in(app, "bob")
    with caplog.at_level(logging.WARNING, logger="lab.security"):
        response = bob.get(f"/statements/alice?delegation={grant}")
    assert response.status_code == HTTPStatus.FORBIDDEN
    page = response.get_data(as_text=True)
    assert not shown(page)
    assert "delegations" not in page
    assert "OperationalError" not in page
    [failed] = events(caplog, "permission_check_failed")
    assert "check=statement" in failed
    assert "error=OperationalError" in failed
    assert "no such table" not in caplog.text


def test_owners_and_admins_need_no_lookup(app: Flask) -> None:
    """Their access does not depend on the delegations table at all."""
    with database(app) as conn:
        conn.execute("DELETE FROM delegations")
    assert signed_in(app, "alice").get("/statements/alice").status_code == HTTPStatus.OK
    assert signed_in(app, "admin").get("/statements/bob").status_code == HTTPStatus.OK
