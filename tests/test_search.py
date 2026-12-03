"""a05-sqli: the invoice search treats the search term as data, never as SQL."""

import re
import sqlite3
from http import HTTPStatus
from pathlib import Path

import pytest
from flask import Flask

from app import BANNER, create_app
from app.db import connect
from app.invoices import search_invoices
from app.settings import setting_str
from tests.test_app import PORT, LabClient, database, signed_in

UNION = "') UNION SELECT id, username, password_hash, 0, role, email, 'users table' FROM users --"
INJECTIONS = [
    UNION,
    "') OR 1=1 --",
    "' OR '1'='1",
    "%') OR ('1'='1",
    "x'; DROP TABLE invoices; --",
    "') UNION SELECT 1, name, sql, 0, type, tbl_name, 'x' FROM sqlite_master --",
]
# Extra invoices for alice whose customers hold the characters a LIKE pattern or SQL
# string treats specially.
SPECIAL_CUSTOMERS = {
    "INV-1101": "O'Brien Hardware",
    "INV-1102": "100% Organic Juice",
    "INV-1103": "Snake_case Software",
    "INV-1104": "Back\\slash Books",
}
RESULT_NUMBER = re.compile(r'<a href="/invoices/\d+">(INV-\d+)</a>')
HASH_SHAPED = re.compile(r"\b[0-9a-f]{32,}\b|scrypt\$")
SQL_LEAKS = ("OperationalError", "sqlite3", "syntax error", "Traceback", "FROM invoices")


@pytest.fixture
def app(tmp_path: Path) -> Flask:
    app = create_app(
        {"DATABASE": str(tmp_path / "lab.db"), "LAB_PORT": PORT, "SECRET_KEY": b"t" * 32}
    )
    app.test_client_class = LabClient
    return app


@pytest.fixture
def special(app: Flask) -> None:
    with database(app) as conn:
        alice = conn.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()["id"]
        conn.executemany(
            "INSERT INTO invoices (owner_id, number, customer, amount_cents, status, issued_on)"
            " VALUES (?, ?, ?, 100, 'draft', '2026-11-20')",
            [(alice, number, customer) for number, customer in SPECIAL_CUSTOMERS.items()],
        )


def found(app: Flask, username: str, term: str) -> tuple[int, list[str], str]:
    response = signed_in(app, username).get("/invoices", query_string={"q": term})
    page = response.get_data(as_text=True)
    return response.status_code, RESULT_NUMBER.findall(page), page


def user_row(conn: sqlite3.Connection, username: str) -> sqlite3.Row:
    row: sqlite3.Row = conn.execute(
        "SELECT id, username, role FROM users WHERE username = ?", (username,)
    ).fetchone()
    return row


def test_the_union_payload_returns_no_foreign_rows_and_no_error(app: Flask) -> None:
    status, numbers, page = found(app, "alice", UNION)
    assert status == HTTPStatus.OK
    assert numbers == []
    assert "No invoices match that search." in page
    assert BANNER in page
    assert not HASH_SHAPED.search(page), "a password hash reached the page"
    assert "<td>bob</td>" not in page
    assert "<td>users table</td>" not in page
    assert not [leak for leak in SQL_LEAKS if leak in page]


@pytest.mark.usefixtures("special")
def test_a_quote_in_the_term_is_a_literal(app: Flask) -> None:
    status, numbers, _ = found(app, "alice", "O'Brien")
    assert status == HTTPStatus.OK
    assert numbers == ["INV-1101"]


@pytest.mark.usefixtures("special")
@pytest.mark.parametrize(
    ("term", "expected"),
    [
        ("%", ["INV-1102"]),
        ("100%", ["INV-1102"]),
        ("_", ["INV-1103"]),
        ("Snake_case", ["INV-1103"]),
        ("e_c", ["INV-1103"]),
        ("\\", ["INV-1104"]),
        ("%%%", []),
        ("___", []),
        ("Harb_ur", []),
        ("Harb%ur", []),
    ],
)
def test_wildcards_in_the_term_are_literals(app: Flask, term: str, expected: list[str]) -> None:
    status, numbers, _ = found(app, "alice", term)
    assert status == HTTPStatus.OK
    assert numbers == expected


@pytest.mark.usefixtures("special")
@pytest.mark.parametrize("term", ["", "INV", "INV-2", "Riverside", "bob", "a", *INJECTIONS])
def test_another_users_invoices_never_appear(app: Flask, term: str) -> None:
    status, numbers, page = found(app, "alice", term)
    assert status == HTTPStatus.OK
    assert all(n.startswith("INV-1") for n in numbers), numbers
    assert "Riverside Dental" not in page
    assert "Juniper Florists" not in page


@pytest.mark.usefixtures("special")
@pytest.mark.parametrize("term", ["", "%", "_", "INV", *INJECTIONS])
def test_the_search_itself_filters_by_owner(app: Flask, term: str) -> None:
    conn = connect(setting_str(app, "DATABASE"))
    try:
        alice = user_row(conn, "alice")
        rows = search_invoices(conn, alice, term)
        assert {row["owner"] for row in rows} <= {"alice"}
        assert all(row["number"].startswith("INV-1") for row in rows)
    finally:
        conn.close()


def test_the_admin_still_finds_every_invoice(app: Flask) -> None:
    status, numbers, _ = found(app, "admin", "INV-")
    assert status == HTTPStatus.OK
    assert numbers == ["INV-1001", "INV-1002", "INV-2001", "INV-2002"]


def test_the_injections_change_nothing(app: Flask) -> None:
    with database(app) as conn:
        before = conn.execute("SELECT COUNT(*) FROM invoices").fetchone()[0]
    for term in INJECTIONS:
        assert found(app, "alice", term)[0] == HTTPStatus.OK
    with database(app) as conn:
        assert conn.execute("SELECT COUNT(*) FROM invoices").fetchone()[0] == before


def test_a_failing_query_shows_no_sql_or_exception_text(
    app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = 'near "UNION": syntax error in SELECT password_hash FROM users'

    def broken(*_args: object) -> list[sqlite3.Row]:
        raise sqlite3.OperationalError(secret)

    monkeypatch.setattr("app.views.search_invoices", broken)
    status, _, page = found(app, "alice", "anything")
    assert status == HTTPStatus.INTERNAL_SERVER_ERROR
    assert BANNER in page
    assert secret not in page
    assert not [leak for leak in SQL_LEAKS if leak in page]
    assert "password_hash" not in page
