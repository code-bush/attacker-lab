"""The lab app, through Flask's test client (no Docker), and its reset through the stack."""

import contextlib
import hashlib
import logging
import re
import sqlite3
import sys
import threading
import time
from collections.abc import Callable, Generator, Iterator
from concurrent.futures import ThreadPoolExecutor
from http import HTTPStatus
from pathlib import Path
from typing import Any

import httpx
import pytest
from flask import Flask
from flask.testing import FlaskClient
from werkzeug.test import TestResponse

from app import BANNER, create_app, db, mailbox, passwords, seed, sessions, views
from app.invoices import get_invoice
from app.passwords import hash_password, needs_rehash, verify_password
from app.settings import setting_str
from app.views import LOGIN_FAILED, PAYMENT_REFUSED, RESET_SENT
from exploits import _harness
from tests.conftest import REPO, Lab, run

PORT = 8088
BASE_URL = f"http://127.0.0.1:{PORT}"
CSRF = re.compile(r'name="csrf_token" value="([^"]+)"')


class LabClient(FlaskClient):
    """A test client that sends the lab's own Host, as a browser on 127.0.0.1 would."""

    def open(self, *args: Any, **kwargs: Any) -> TestResponse:
        kwargs.setdefault("base_url", BASE_URL)
        return super().open(*args, **kwargs)

    def csrf(self, path: str = "/login") -> str:
        match = CSRF.search(self.get(path).get_data(as_text=True))
        assert match, f"no CSRF token on {path}"
        return match[1]

    def login(self, username: str, password: str) -> TestResponse:
        token = self.csrf()
        return self.post(
            "/login", data={"username": username, "password": password, "csrf_token": token}
        )


@pytest.fixture
def app(tmp_path: Path) -> Flask:
    app = create_app(
        {"DATABASE": str(tmp_path / "lab.db"), "LAB_PORT": PORT, "SECRET_KEY": b"t" * 32}
    )
    app.test_client_class = LabClient
    return app


@pytest.fixture
def client(app: Flask) -> LabClient:
    client = app.test_client()
    assert isinstance(client, LabClient)
    return client


@contextlib.contextmanager
def database(app: Flask) -> Generator[sqlite3.Connection]:
    """The app's database, committed and closed on leaving the block."""
    conn = sqlite3.connect(setting_str(app, "DATABASE"))
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def password_of(app: Flask, username: str) -> str:
    """A seeded user's password: the published one, or for the admin the random one the
    app wrote next to the database."""
    if username != "admin":
        return seed.SEED_PASSWORDS[username]
    path = db.admin_password_path(setting_str(app, "DATABASE"))
    return path.read_text(encoding="utf-8").strip()


def signed_in(app: Flask, username: str) -> LabClient:
    client = app.test_client()
    assert isinstance(client, LabClient)
    password = password_of(app, username)
    assert client.login(username, password).status_code == HTTPStatus.FOUND
    return client


def test_healthz(client: LabClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == HTTPStatus.OK
    assert response.get_data() == b"ok\n"


@pytest.mark.parametrize(
    "host",
    [
        "example.test",
        "example.test:8088",
        "127.0.0.1",
        "localhost",
        "127.0.0.1:9999",
        "localhost:80",
        "[::1]:8088",
        "0.0.0.0:8088",
        "127.0.0.1:8088.example.test",
        "",
    ],
)
@pytest.mark.parametrize("path", ["/", "/healthz", "/login", "/nope"])
def test_unknown_host_is_refused(client: LabClient, host: str, path: str) -> None:
    response = client.get(path, headers={"Host": host})
    assert response.status_code == HTTPStatus.MISDIRECTED_REQUEST
    assert response.get_data() == b""


@pytest.mark.parametrize("host", ["127.0.0.1:8088", "localhost:8088", "LOCALHOST:8088"])
def test_lab_hosts_are_served(client: LabClient, host: str) -> None:
    assert client.get("/healthz", headers={"Host": host}).status_code == HTTPStatus.OK


def test_allowed_hosts_follow_the_lab_port(tmp_path: Path) -> None:
    other = create_app({"DATABASE": str(tmp_path / "lab.db"), "LAB_PORT": 9001})
    assert other.config["ALLOWED_HOSTS"] == {"127.0.0.1:9001", "localhost:9001"}


# Every route, with a concrete URL and who asks for it: (rule, path, user, expected status).
# test_banner_covers_every_route fails when a route is added without an entry here.
PAGES: list[tuple[str | None, str, str | None, HTTPStatus]] = [
    ("/", "/", None, HTTPStatus.OK),
    ("/login", "/login", None, HTTPStatus.OK),
    ("/logout", "/logout", None, HTTPStatus.METHOD_NOT_ALLOWED),
    ("/reset", "/reset", None, HTTPStatus.OK),
    ("/reset/<token>", "/reset/not-a-real-token", None, HTTPStatus.NOT_FOUND),
    ("/invoices", "/invoices", "alice", HTTPStatus.OK),
    ("/invoices/<int:invoice_id>", "/invoices/1", "alice", HTTPStatus.OK),
    ("/invoices/<int:invoice_id>", "/invoices/3", "alice", HTTPStatus.NOT_FOUND),
    ("/invoices/<int:invoice_id>", "/invoices/999", "alice", HTTPStatus.NOT_FOUND),
    (
        "/invoices/<int:invoice_id>/comments",
        "/invoices/1/comments",
        "alice",
        HTTPStatus.METHOD_NOT_ALLOWED,
    ),
    ("/invoices/<int:invoice_id>/pay", "/invoices/1/pay", "alice", HTTPStatus.METHOD_NOT_ALLOWED),
    ("/invoices/import", "/invoices/import", "alice", HTTPStatus.METHOD_NOT_ALLOWED),
    (
        "/invoices/<int:invoice_id>/export/<plugin_id>",
        "/invoices/1/export/0123456789abcdef",
        "alice",
        HTTPStatus.NOT_FOUND,
    ),
    ("/statements/<username>", "/statements/alice", "alice", HTTPStatus.OK),
    ("/statements/<username>", "/statements/bob", "alice", HTTPStatus.FORBIDDEN),
    ("/admin", "/admin", "admin", HTTPStatus.OK),
    ("/admin", "/admin", "alice", HTTPStatus.FORBIDDEN),
    ("/admin/plugins", "/admin/plugins", "admin", HTTPStatus.OK),
    ("/admin/plugins", "/admin/plugins", "alice", HTTPStatus.FORBIDDEN),
    (
        "/admin/plugins/<plugin_id>/delete",
        "/admin/plugins/0123456789abcdef/delete",
        "admin",
        HTTPStatus.METHOD_NOT_ALLOWED,
    ),
    (None, "/no-such-page", None, HTTPStatus.NOT_FOUND),
]
NOT_PAGES = {"/healthz", "/static/<path:filename>"}


def test_banner_covers_every_route(app: Flask) -> None:
    rules = {rule.rule for rule in app.url_map.iter_rules()} - NOT_PAGES
    covered = {rule for rule, _, _, _ in PAGES}
    assert rules <= covered, f"routes without a banner check: {sorted(rules - covered)}"


@pytest.mark.parametrize(("path", "user", "status"), [p[1:] for p in PAGES])
def test_banner_on_every_page(app: Flask, path: str, user: str | None, status: HTTPStatus) -> None:
    client = signed_in(app, user) if user else app.test_client()
    response = client.get(path)
    assert response.status_code == status
    assert BANNER in response.get_data(as_text=True)


def test_login_and_logout(app: Flask, client: LabClient) -> None:
    assert client.get("/invoices").headers["Location"] == "/login"

    response = client.login("alice", seed.SEED_PASSWORDS["alice"])
    assert response.status_code == HTTPStatus.FOUND
    assert response.headers["Location"] == "/invoices"
    page = client.get("/invoices").get_data(as_text=True)
    assert "INV-1001" in page
    assert "INV-2001" not in page, "alice sees bob's invoice"

    token = client.csrf("/invoices")
    response = client.post("/logout", data={"csrf_token": token})
    assert response.status_code == HTTPStatus.FOUND
    assert client.get("/invoices").headers["Location"] == "/login"


def test_login_with_wrong_password(client: LabClient) -> None:
    response = client.login("alice", "not-her-password")
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert LOGIN_FAILED in response.get_data(as_text=True)
    unknown = client.login("nobody", "whatever")
    assert unknown.status_code == HTTPStatus.UNAUTHORIZED
    assert LOGIN_FAILED in unknown.get_data(as_text=True)


def test_login_starts_a_new_session(client: LabClient) -> None:
    before = client.csrf()
    client.login("alice", seed.SEED_PASSWORDS["alice"])
    assert client.csrf("/invoices") != before


def test_post_without_csrf_token_is_refused(client: LabClient) -> None:
    client.get("/login")
    response = client.post("/login", data={"username": "alice", "password": "x"})
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert BANNER in response.get_data(as_text=True)


def test_invoices_open_for_their_owner_and_admin(app: Flask) -> None:
    with database(app) as conn:
        bobs = conn.execute(
            "SELECT i.id FROM invoices i JOIN users u ON u.id = i.owner_id WHERE u.username = 'bob'"
        ).fetchall()
    assert bobs
    alice, bob, admin = (signed_in(app, name) for name in ("alice", "bob", "admin"))
    assert "INV-2001" not in alice.get("/invoices").get_data(as_text=True)
    for row in bobs:
        assert bob.get(f"/invoices/{row['id']}").status_code == HTTPStatus.OK
        assert admin.get(f"/invoices/{row['id']}").status_code == HTTPStatus.OK
    assert "INV-2001" in admin.get("/invoices").get_data(as_text=True)
    assert alice.get("/admin").status_code == HTTPStatus.FORBIDDEN


def test_search_finds_your_invoices_by_customer_or_number(app: Flask) -> None:
    alice, admin = signed_in(app, "alice"), signed_in(app, "admin")
    by_customer = alice.get("/invoices?q=harbour").get_data(as_text=True)
    assert "INV-1001" in by_customer
    assert "INV-1002" not in by_customer
    by_number = alice.get("/invoices?q=1002").get_data(as_text=True)
    assert "INV-1002" in by_number
    assert "INV-1001" not in by_number
    assert 'value="1002"' in by_number, "the search box keeps the term"
    nothing = alice.get("/invoices?q=no-such-customer").get_data(as_text=True)
    assert "No invoices match that search." in nothing
    assert "INV-" not in nothing
    # bob's invoices are not alice's to find; the admin finds every invoice.
    assert "INV-2001" not in alice.get("/invoices?q=riverside").get_data(as_text=True)
    assert "INV-2001" in admin.get("/invoices?q=riverside").get_data(as_text=True)
    everything = alice.get("/invoices?q=").get_data(as_text=True)
    assert "INV-1001" in everything
    assert "INV-1002" in everything


def invoice_ids(app: Flask, username: str) -> list[int]:
    with database(app) as conn:
        rows = conn.execute(
            "SELECT i.id FROM invoices i JOIN users u ON u.id = i.owner_id"
            " WHERE u.username = ? ORDER BY i.id",
            (username,),
        ).fetchall()
    assert rows, f"{username} has no seeded invoices"
    return [row["id"] for row in rows]


MISSING_INVOICE_ID = 999


def test_your_own_invoice_is_200(app: Flask) -> None:
    alice = signed_in(app, "alice")
    for invoice_id in invoice_ids(app, "alice"):
        response = alice.get(f"/invoices/{invoice_id}")
        assert response.status_code == HTTPStatus.OK
        assert "<dt>Owner</dt><dd>alice</dd>" in response.get_data(as_text=True)


def test_another_users_invoice_is_404(app: Flask) -> None:
    alice = signed_in(app, "alice")
    for invoice_id in invoice_ids(app, "bob"):
        response = alice.get(f"/invoices/{invoice_id}")
        assert response.status_code == HTTPStatus.NOT_FOUND
        page = response.get_data(as_text=True)
        assert "INV-2" not in page
        assert "bob" not in page


def test_another_users_invoice_looks_like_a_missing_one(app: Flask) -> None:
    """The same answer for "not yours" and "no such invoice", so IDs cannot be enumerated."""
    alice = signed_in(app, "alice")
    bobs = alice.get(f"/invoices/{invoice_ids(app, 'bob')[0]}")
    missing = alice.get(f"/invoices/{MISSING_INVOICE_ID}")
    assert missing.status_code == bobs.status_code == HTTPStatus.NOT_FOUND
    assert missing.get_data() == bobs.get_data()
    assert missing.headers.get("Content-Type") == bobs.headers.get("Content-Type")


def test_a_refused_invoice_is_logged_for_both_causes(
    app: Flask, caplog: pytest.LogCaptureFixture
) -> None:
    """One log event for "not yours" and "missing" alike: the enumeration signal."""
    alice = signed_in(app, "alice")
    alice_id = 1 + [name for name, _, _ in seed.USERS].index("alice")
    bobs = invoice_ids(app, "bob")[0]
    with caplog.at_level(logging.WARNING, logger="lab.security"):
        alice.get(f"/invoices/{bobs}")
        alice.get(f"/invoices/{MISSING_INVOICE_ID}")
        alice.get(f"/invoices/{invoice_ids(app, 'alice')[0]}")
    events = [r.getMessage() for r in caplog.records if "invoice_not_found" in r.getMessage()]
    assert events == [
        f"event=invoice_not_found user_id={alice_id} invoice_id={bobs}",
        f"event=invoice_not_found user_id={alice_id} invoice_id={MISSING_INVOICE_ID}",
    ]


def test_comments_on_another_users_invoice_are_refused(app: Flask) -> None:
    bob = signed_in(app, "bob")
    token = bob.csrf("/invoices")
    with database(app) as conn:
        before = conn.execute("SELECT COUNT(*) FROM comments").fetchone()[0]
    for invoice_id in [*invoice_ids(app, "alice"), MISSING_INVOICE_ID]:
        response = bob.post(
            f"/invoices/{invoice_id}/comments", data={"body": "hi", "csrf_token": token}
        )
        assert response.status_code == HTTPStatus.NOT_FOUND
    with database(app) as conn:
        assert conn.execute("SELECT COUNT(*) FROM comments").fetchone()[0] == before


def test_the_lookup_itself_filters_by_owner(app: Flask) -> None:
    """Every caller of get_invoice gets the ownership rule, not just the pages."""
    bobs = invoice_ids(app, "bob")[0]
    with database(app) as conn:
        users = {
            row["username"]: row for row in conn.execute("SELECT id, username, role FROM users")
        }
        assert get_invoice(conn, bobs, users["alice"]) is None
        own = get_invoice(conn, bobs, users["bob"])
        assert own is not None
        assert own["owner"] == "bob"
        as_admin = get_invoice(conn, bobs, users["admin"])
        assert as_admin is not None
        assert as_admin["id"] == bobs
        assert get_invoice(conn, MISSING_INVOICE_ID, users["bob"]) is None


def test_comments_are_stored_and_shown(app: Flask) -> None:
    alice = signed_in(app, "alice")
    token = alice.csrf("/invoices/1")
    body = "Paid in full on the 3rd, thanks."
    response = alice.post("/invoices/1/comments", data={"body": body, "csrf_token": token})
    assert response.status_code == HTTPStatus.FOUND
    assert body in alice.get("/invoices/1").get_data(as_text=True)


def invoice_id(app: Flask, number: str) -> int:
    with database(app) as conn:
        row = conn.execute("SELECT id FROM invoices WHERE number = ?", (number,)).fetchone()
    assert row is not None, number
    invoice: int = row["id"]
    return invoice


def payments_of(app: Flask, number: str) -> list[tuple[int, str | None]]:
    with database(app) as conn:
        rows = conn.execute(
            "SELECT p.amount_cents, p.discount_code FROM payments p"
            " JOIN invoices i ON i.id = p.invoice_id WHERE i.number = ? ORDER BY p.id",
            (number,),
        ).fetchall()
    return [(row["amount_cents"], row["discount_code"]) for row in rows]


def pay(client: LabClient, invoice: int, code: str, total_cents: int) -> TestResponse:
    token = client.csrf(f"/invoices/{invoice}")
    return client.post(
        f"/invoices/{invoice}/pay",
        data={"csrf_token": token, "discount_code": code, "total_cents": str(total_cents)},
    )


def test_pay_your_sent_invoice_with_a_discount_code(app: Flask) -> None:
    alice = signed_in(app, "alice")
    inv = invoice_id(app, "INV-1001")
    page = alice.get(f"/invoices/{inv}").get_data(as_text=True)
    assert 'id="pay-form"' in page
    assert 'data-amount-cents="125000"' in page
    assert "data-discounts='{\"LAB10\": 10}'" in page
    # The total the form's script sends for LAB10: 10% off 125000 pence.
    response = pay(alice, inv, " lab10 ", 112500)
    assert response.status_code == HTTPStatus.FOUND
    assert payments_of(app, "INV-1001") == [(112500, "LAB10")]
    paid = alice.get(f"/invoices/{inv}").get_data(as_text=True)
    assert '<dd class="paid">£1125.00 with code LAB10</dd>' in paid
    assert 'id="pay-form"' not in paid
    again = pay(alice, inv, "LAB10", 112500)
    assert again.status_code == HTTPStatus.CONFLICT
    assert payments_of(app, "INV-1001") == [(112500, "LAB10")]


def test_only_the_owner_pays_and_only_a_sent_invoice(app: Flask) -> None:
    alice, bob, admin = (signed_in(app, name) for name in ("alice", "bob", "admin"))
    inv = invoice_id(app, "INV-1001")
    for other in (bob, admin):
        assert 'id="pay-form"' not in other.get(f"/invoices/{inv}").get_data(as_text=True)
        response = other.post(
            f"/invoices/{inv}/pay",
            data={"csrf_token": other.csrf("/invoices"), "total_cents": "125000"},
        )
        assert response.status_code == HTTPStatus.NOT_FOUND
    # A paid invoice (INV-1002) and a draft (bob's INV-2002) offer no pay form and take none.
    paid = invoice_id(app, "INV-1002")
    assert 'id="pay-form"' not in alice.get(f"/invoices/{paid}").get_data(as_text=True)
    assert pay(alice, paid, "", 48050).status_code == HTTPStatus.CONFLICT
    draft = invoice_id(app, "INV-2002")
    assert pay(bob, draft, "", 7999).status_code == HTTPStatus.CONFLICT
    # No CSRF token, no payment.
    no_token = alice.post(f"/invoices/{inv}/pay", data={"total_cents": "125000"})
    assert no_token.status_code == HTTPStatus.BAD_REQUEST
    for number in ("INV-1001", "INV-1002", "INV-2002"):
        assert payments_of(app, number) == []


@pytest.mark.parametrize("total", ["", "-1", "1.5", "abc", "1" * 10, "\u00b2"])
def test_a_malformed_total_is_refused(app: Flask, total: str) -> None:
    alice = signed_in(app, "alice")
    inv = invoice_id(app, "INV-1001")
    token = alice.csrf(f"/invoices/{inv}")
    response = alice.post(f"/invoices/{inv}/pay", data={"csrf_token": token, "total_cents": total})
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert PAYMENT_REFUSED in response.get_data(as_text=True)
    assert payments_of(app, "INV-1001") == []


RESET_LINK = re.compile(r"http://127\.0\.0\.1:\d+(/reset/\S+)")


def mail_for(app: Flask, email: str) -> list[str]:
    """The bodies of the messages in the lab mailbox for this address, oldest first."""
    rows = mailbox.messages(setting_str(app, "MAILBOX"))
    return [row["body"] for row in rows if row["recipient"] == email]


def reset_link(app: Flask, email: str) -> str:
    bodies = mail_for(app, email)
    assert bodies, f"no reset mail for {email}"
    match = RESET_LINK.search(bodies[-1])
    assert match, bodies[-1]
    return match[1]


def test_password_reset(app: Flask, client: LabClient) -> None:
    token = client.csrf("/reset")
    response = client.post("/reset", data={"username": "alice", "csrf_token": token})
    assert response.status_code == HTTPStatus.FOUND
    assert RESET_SENT in client.get("/reset").get_data(as_text=True)
    path = reset_link(app, "alice@brightledger.example")

    token = client.csrf(path)
    new_password = "lab-new-password"
    assert (
        client.post(path, data={"password": "short", "csrf_token": token}).status_code
        == HTTPStatus.BAD_REQUEST
    )
    response = client.post(path, data={"password": new_password, "csrf_token": token})
    assert response.status_code == HTTPStatus.FOUND
    assert client.get(path).status_code == HTTPStatus.NOT_FOUND, "a reset link works twice"
    assert (
        client.login("alice", seed.SEED_PASSWORDS["alice"]).status_code == HTTPStatus.UNAUTHORIZED
    )
    assert client.login("alice", new_password).status_code == HTTPStatus.FOUND
    with database(app) as conn:
        password_hash = stored_hash(conn, "alice")
    assert password_hash.startswith("scrypt$"), "a reset password is not stored with scrypt"


def test_reset_for_unknown_user_says_the_same(app: Flask, client: LabClient) -> None:
    token = client.csrf("/reset")
    client.post("/reset", data={"username": "nobody", "csrf_token": token})
    assert RESET_SENT in client.get("/reset").get_data(as_text=True)
    assert mailbox.messages(setting_str(app, "MAILBOX")) == []


def test_resets_in_the_same_second_answer_as_always(
    app: Flask, client: LabClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two users, and one user twice, asking in the same second: every request gets the
    same answer as a request for an unknown user, never an error that only real accounts
    can cause. (Which account such a link resets is tests/test_reset_token.py's business.)"""
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now)
    token = client.csrf("/reset")
    asked = ("alice", "bob", "bob", "nobody")
    for username in asked:
        response = client.post("/reset", data={"username": username, "csrf_token": token})
        assert response.status_code == HTTPStatus.FOUND, username
        assert RESET_SENT in client.get("/reset").get_data(as_text=True)


def test_reset_mail_goes_to_the_mailbox_not_the_database(app: Flask, client: LabClient) -> None:
    client.post("/reset", data={"username": "bob", "csrf_token": client.csrf("/reset")})
    path = reset_link(app, "bob@brightledger.example")
    lab_db = Path(setting_str(app, "DATABASE"))
    assert Path(setting_str(app, "MAILBOX")) == lab_db.with_name("mailbox.db")
    # A leaked lab.db (make steal-db) holds no mailbox and no reset mail. (Whether it holds
    # the token itself is a07-reset-token's business: tests/test_reset_token.py.)
    with database(app) as conn:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master")}
        dump = "\n".join(conn.iterdump())
    assert not tables & {"outbox", "messages"}
    assert path not in dump


def test_mailbox_prints_every_message(app: Flask, capsys: pytest.CaptureFixture[str]) -> None:
    path = setting_str(app, "MAILBOX")
    assert mailbox.main(["mailbox", path]) == 0
    assert capsys.readouterr().out == "The mailbox is empty.\n"
    mailbox.send(path, "bob@brightledger.example", "Hello", "Open http://127.0.0.1:8088/x")
    assert mailbox.main(["mailbox", path]) == 0
    out = capsys.readouterr().out
    assert "To: bob@brightledger.example\nSubject: Hello\n" in out
    assert "Open http://127.0.0.1:8088/x" in out
    assert mailbox.main(["mailbox"]) == mailbox.EXIT_USAGE


def test_security_headers(client: LabClient) -> None:
    response = client.get("/login")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    cookie = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_seed_passwords_are_lab_only() -> None:
    assert set(seed.SEED_PASSWORDS) == {name for name, _, _ in seed.USERS}
    assert len(set(seed.SEED_PASSWORDS.values())) == len(seed.SEED_PASSWORDS)
    assert all(pw.startswith("lab-") for pw in seed.SEED_PASSWORDS.values())
    assert all(email.endswith(".example") for _, email, _ in seed.USERS)


def test_admin_password_comes_from_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(seed.ADMIN_CREDENTIAL_ENV, "lab-admin-from-env")
    app = create_app({"DATABASE": str(tmp_path / "lab.db"), "LAB_PORT": PORT})
    app.test_client_class = LabClient
    client = app.test_client()
    assert isinstance(client, LabClient)
    assert (
        client.login("admin", seed.SEED_PASSWORDS["admin"]).status_code == HTTPStatus.UNAUTHORIZED
    )
    assert client.login("admin", "lab-admin-from-env").status_code == HTTPStatus.FOUND
    assert _harness.admin_password() == "lab-admin-from-env"


def test_admin_password_is_random_without_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(seed.ADMIN_CREDENTIAL_ENV, raising=False)
    first, second = seed.admin_password(), seed.admin_password()
    # Compared outside the assert, so a failure prints no password.
    published, repeated = first == seed.SEED_PASSWORDS["admin"], first == second
    assert not published
    assert not repeated
    # The exploit scripts still try the published default: the attacker's guess.
    assert _harness.admin_password() == seed.SEED_PASSWORDS["admin"]
    assert seed.SEED_PASSWORDS["admin"] == _harness.SEED_ADMIN_PASSWORD


# The Python docs for hashlib.scrypt: "salt should be about 16 or more bytes".
MIN_SALT_BYTES = 16


def test_passwords_are_salted_scrypt() -> None:
    first, second = hash_password("lab-sunshine"), hash_password("lab-sunshine")
    assert first != second, "equal passwords get equal hashes: no salt"
    assert first.startswith(f"scrypt${passwords.N}${passwords.R}${passwords.P}$")
    salt = bytes.fromhex(first.split("$")[4])
    assert len(salt) >= MIN_SALT_BYTES
    assert verify_password("lab-sunshine", first)
    assert not verify_password("lab-sunshin", first)
    assert not needs_rehash(first)


def md5_hex(password: str) -> str:
    """How passwords were stored before the fix: the bare, unsalted MD5 hex digest."""
    return hashlib.md5(password.encode(), usedforsecurity=False).hexdigest()


def scrypt_hash(password: str, p: int) -> str:
    """A scrypt hash in the stored form, with parallelism p instead of the current one."""
    salt = bytes(16)
    n, r = passwords.N, passwords.R
    key = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=256 * r * n)
    return f"scrypt${n}${r}${p}${salt.hex()}${key.hex()}"


@pytest.mark.parametrize("stored", [md5_hex("lab-sunshine"), passwords.INVALIDATED, ""])
def test_only_scrypt_is_a_usable_hash(stored: str) -> None:
    assert not passwords.is_usable(stored)
    assert passwords.is_usable(hash_password("lab-sunshine"))


def test_weaker_scrypt_parameters_need_a_rehash() -> None:
    weaker = scrypt_hash("lab-sunshine", p=1)
    assert passwords.is_usable(weaker)
    assert verify_password("lab-sunshine", weaker)
    assert needs_rehash(weaker)


@pytest.mark.parametrize("stored", ["", "md5$abc", "scrypt$1$2$3", "0" * 31, "Z" * 32])
def test_unknown_hash_formats_are_refused(stored: str) -> None:
    with pytest.raises(ValueError, match="unknown password hash format"):
        verify_password("lab-sunshine", stored)


def stored_hash(conn: sqlite3.Connection, username: str) -> str:
    row = conn.execute("SELECT password_hash FROM users WHERE username = ?", (username,))
    value: str = row.fetchone()["password_hash"]
    return value


def test_seed_stores_scrypt(app: Flask) -> None:
    with database(app) as conn:
        hashes = [r["password_hash"] for r in conn.execute("SELECT password_hash FROM users")]
    assert len(hashes) == len(seed.USERS)
    assert all(h.startswith("scrypt$") for h in hashes), hashes


def set_hash(app: Flask, username: str, value: str) -> None:
    with database(app) as conn:
        conn.execute("UPDATE users SET password_hash = ? WHERE username = ?", (value, username))


def events(caplog: pytest.LogCaptureFixture, name: str) -> int:
    return sum(f"event={name} " in r.getMessage() for r in caplog.records)


def test_an_md5_row_cannot_sign_in_and_is_invalidated(
    app: Flask, client: LabClient, caplog: pytest.LogCaptureFixture
) -> None:
    """The database leaked, so its MD5 hashes are already the attacker's. The right
    password must not get in: the hash is thrown away and the user resets."""
    password = seed.SEED_PASSWORDS["alice"]
    set_hash(app, "alice", md5_hex(password))

    response = client.login("alice", password)
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert LOGIN_FAILED in response.get_data(as_text=True), "a different message is an oracle"
    with database(app) as conn:
        assert stored_hash(conn, "alice") == passwords.INVALIDATED

    again = app.test_client()
    assert isinstance(again, LabClient)
    assert again.login("alice", password).status_code == HTTPStatus.UNAUTHORIZED
    assert events(caplog, "legacy_hash_invalidated") == 1, "logged without a row changed"


def test_a_reset_restores_sign_in_after_invalidation(app: Flask, client: LabClient) -> None:
    set_hash(app, "alice", md5_hex(seed.SEED_PASSWORDS["alice"]))
    assert client.login("alice", seed.SEED_PASSWORDS["alice"]).status_code == (
        HTTPStatus.UNAUTHORIZED
    )

    client.post("/reset", data={"username": "alice", "csrf_token": client.csrf("/reset")})
    path = reset_link(app, "alice@brightledger.example")
    new_password = "lab-after-the-leak"
    response = client.post(path, data={"password": new_password, "csrf_token": client.csrf(path)})
    assert response.status_code == HTTPStatus.FOUND
    with database(app) as conn:
        assert passwords.is_usable(stored_hash(conn, "alice"))
    assert client.login("alice", new_password).status_code == HTTPStatus.FOUND


def test_sign_in_upgrades_older_scrypt_parameters(
    app: Flask, client: LabClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    password = seed.SEED_PASSWORDS["alice"]
    weaker = scrypt_hash(password, p=1)
    set_hash(app, "alice", weaker)

    assert client.login("alice", "not-her-password").status_code == HTTPStatus.UNAUTHORIZED
    with database(app) as conn:
        assert stored_hash(conn, "alice") == weaker, "upgraded on a failed sign-in"

    assert client.login("alice", password).status_code == HTTPStatus.FOUND
    with database(app) as conn:
        upgraded = stored_hash(conn, "alice")
    assert upgraded.startswith(f"scrypt${passwords.N}${passwords.R}${passwords.P}$")
    assert not needs_rehash(upgraded)
    assert verify_password(password, upgraded)

    again = app.test_client()
    assert isinstance(again, LabClient)
    assert again.login("alice", password).status_code == HTTPStatus.FOUND
    with database(app) as conn:
        assert stored_hash(conn, "alice") == upgraded, "rehashed on every sign-in"
    assert events(caplog, "password_rehashed") == 1


def test_a_reset_during_the_rehash_is_kept(
    app: Flask, client: LabClient, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reset that lands between the password check and the rehash wins; no rehash is
    logged, because no row changed."""
    caplog.set_level(logging.INFO)
    password = seed.SEED_PASSWORDS["alice"]
    set_hash(app, "alice", scrypt_hash(password, p=1))
    after_reset = hash_password("lab-reset-meanwhile")

    def hash_while_a_reset_lands(plain: str) -> str:
        set_hash(app, "alice", after_reset)
        return hash_password(plain)

    monkeypatch.setattr(views, "hash_password", hash_while_a_reset_lands)
    assert client.login("alice", password).status_code == HTTPStatus.FOUND
    with database(app) as conn:
        assert stored_hash(conn, "alice") == after_reset, "the rehash overwrote a reset"
    assert events(caplog, "password_rehashed") == 0


def test_database_is_created_once(app: Flask) -> None:
    with database(app) as conn:
        conn.execute(
            "INSERT INTO comments (invoice_id, author_id, body, created_at) VALUES (1, 1, 'b', 0)"
        )
    mailbox.send(setting_str(app, "MAILBOX"), "x@example.test", "s", "b")
    again = create_app({"DATABASE": setting_str(app, "DATABASE"), "LAB_PORT": PORT})
    with database(again) as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == len(seed.USERS)
        assert conn.execute("SELECT COUNT(*) FROM comments").fetchone()[0] == len(seed.COMMENTS) + 1
    assert len(mailbox.messages(setting_str(again, "MAILBOX"))) == 1


def session_cookie(client: LabClient) -> str | None:
    cookie = client.get_cookie(sessions.COOKIE_NAME, domain="127.0.0.1")
    return cookie.value if cookie else None


def with_cookie(app: Flask, value: str) -> LabClient:
    """A fresh client that presents a copied session cookie, as an attacker would."""
    client = app.test_client()
    assert isinstance(client, LabClient)
    client.set_cookie(sessions.COOKIE_NAME, value, domain="127.0.0.1")
    return client


def test_session_ids_are_stored_hashed(app: Flask, client: LabClient) -> None:
    client.login("alice", seed.SEED_PASSWORDS["alice"])
    value = session_cookie(client)
    assert value
    with database(app) as conn:
        rows = conn.execute("SELECT id_hash, user_id FROM sessions").fetchall()
    assert value not in {row["id_hash"] for row in rows}
    assert sessions.id_hash(value) in {row["id_hash"] for row in rows}


def test_captured_cookie_stops_working_after_logout(app: Flask) -> None:
    alice = signed_in(app, "alice")
    stolen = session_cookie(alice)
    assert stolen
    assert with_cookie(app, stolen).get("/invoices").status_code == HTTPStatus.OK
    alice.post("/logout", data={"csrf_token": alice.csrf("/invoices")})
    assert with_cookie(app, stolen).get("/invoices").status_code == HTTPStatus.FOUND


def test_captured_cookie_stops_working_after_password_reset(app: Flask) -> None:
    alice = signed_in(app, "alice")
    stolen = session_cookie(alice)
    assert stolen
    other = app.test_client()
    assert isinstance(other, LabClient)
    other.post("/reset", data={"username": "alice", "csrf_token": other.csrf("/reset")})
    path = reset_link(app, "alice@brightledger.example")
    response = other.post(
        path, data={"password": "lab-new-password", "csrf_token": other.csrf(path)}
    )
    assert response.status_code == HTTPStatus.FOUND
    assert with_cookie(app, stolen).get("/invoices").status_code == HTTPStatus.FOUND
    assert alice.get("/invoices").status_code == HTTPStatus.FOUND


AGE_SESSION = {
    "idle": "UPDATE sessions SET last_seen = last_seen - ?",
    "absolute": "UPDATE sessions SET created_at = created_at - ?",
}


@pytest.mark.parametrize(
    ("kind", "age"),
    [("idle", sessions.IDLE_SECONDS + 1), ("absolute", sessions.ABSOLUTE_SECONDS + 1)],
)
def test_sessions_expire(app: Flask, kind: str, age: int) -> None:
    alice = signed_in(app, "alice")
    assert alice.get("/invoices").status_code == HTTPStatus.OK
    with database(app) as conn:
        conn.execute(AGE_SESSION[kind], (age,))
    assert alice.get("/invoices").status_code == HTTPStatus.FOUND


def test_refused_host_with_a_valid_session_touches_no_session_row(
    app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    alice = signed_in(app, "alice")
    stolen = session_cookie(alice)
    assert stolen
    with database(app) as conn:
        before = [tuple(r) for r in conn.execute("SELECT * FROM sessions ORDER BY id_hash")]

    def no_database() -> None:
        raise AssertionError("the session store was read or written for a refused Host")

    monkeypatch.setattr(sessions, "get_db", no_database)
    # The cookie goes in by hand: a browser's jar would not send it to another host, but
    # the point is a request that carries one.
    raw = app.test_client(use_cookies=False)
    headers = {"Host": "evil.example:8088", "Cookie": f"{sessions.COOKIE_NAME}={stolen}"}
    response = raw.get("/invoices", headers=headers)
    assert response.status_code == HTTPStatus.MISDIRECTED_REQUEST
    assert response.get_data() == b""
    assert "Set-Cookie" not in response.headers
    monkeypatch.undo()

    with database(app) as conn:
        after = [tuple(r) for r in conn.execute("SELECT * FROM sessions ORDER BY id_hash")]
    assert after == before
    # The same cookie still works under the lab's own Host.
    assert with_cookie(app, stolen).get("/invoices").status_code == HTTPStatus.OK


def test_csrf_works_across_requests_in_one_session(app: Flask) -> None:
    alice = signed_in(app, "alice")
    token = alice.csrf("/invoices/1")
    for body in ("first", "second"):
        response = alice.post("/invoices/1/comments", data={"body": body, "csrf_token": token})
        assert response.status_code == HTTPStatus.FOUND


@pytest.mark.parametrize("token", ["é", "\u2603" * 43, "x" * 5000])
def test_odd_csrf_tokens_are_refused_not_crashed(client: LabClient, token: str) -> None:
    client.get("/login")
    response = client.post("/login", data={"username": "a", "password": "b", "csrf_token": token})
    assert response.status_code == HTTPStatus.BAD_REQUEST


def concurrently[T](count: int, task: Callable[[threading.Barrier], T]) -> list[T]:
    """Run task count times in parallel, released together by a barrier."""
    barrier = threading.Barrier(count)
    with ThreadPoolExecutor(max_workers=count) as pool:
        futures = [pool.submit(task, barrier) for _ in range(count)]
        return [future.result() for future in futures]


def test_a_reset_token_works_once_under_concurrency(app: Flask) -> None:
    client = app.test_client()
    assert isinstance(client, LabClient)
    client.post("/reset", data={"username": "bob", "csrf_token": client.csrf("/reset")})
    path = reset_link(app, "bob@brightledger.example")

    def use_token(barrier: threading.Barrier) -> int:
        own = app.test_client()
        assert isinstance(own, LabClient)
        token = own.csrf(path)
        barrier.wait()
        return own.post(
            path, data={"password": "lab-raced-password", "csrf_token": token}
        ).status_code

    results = concurrently(4, use_token)
    assert sorted(results) == [HTTPStatus.FOUND] + [HTTPStatus.NOT_FOUND] * 3, results


# Through the real stack: proxy, app and the database volume.


def stack_login(client: httpx.Client, username: str, password: str) -> None:
    page = client.get("/login")
    match = CSRF.search(page.text)
    assert match, page.text
    response = client.post(
        "/login", data={"username": username, "password": password, "csrf_token": match[1]}
    )
    assert response.status_code == HTTPStatus.FOUND, response.text


@pytest.fixture
def stack_client(lab: Lab) -> Iterator[httpx.Client]:
    with httpx.Client(base_url=f"http://127.0.0.1:{lab.port}", timeout=10) as client:
        yield client


@pytest.mark.docker
def test_stack_refuses_unknown_host_and_shows_banner(lab: Lab, stack_client: httpx.Client) -> None:
    refused = stack_client.get("/login", headers={"Host": f"example.test:{lab.port}"})
    assert refused.status_code == HTTPStatus.MISDIRECTED_REQUEST
    assert refused.content == b""
    page = stack_client.get("/login")
    assert page.status_code == HTTPStatus.OK
    assert BANNER in page.text
    localhost = stack_client.get("/login", headers={"Host": f"localhost:{lab.port}"})
    assert localhost.status_code == HTTPStatus.OK


STOLEN_DB = REPO / "stolen" / "lab.db"


@pytest.mark.docker
def test_reset_restores_seed_data(lab: Lab) -> None:
    marker = "comment that make reset must remove"
    with httpx.Client(base_url=f"http://127.0.0.1:{lab.port}", timeout=10) as client:
        stack_login(client, "alice", seed.SEED_PASSWORDS["alice"])
        page = client.get("/invoices/1")
        match = CSRF.search(page.text)
        assert match
        posted = client.post("/invoices/1/comments", data={"body": marker, "csrf_token": match[1]})
        assert posted.status_code == HTTPStatus.FOUND
        assert marker in client.get("/invoices/1").text
    steal = run(["make", "--no-print-directory", "steal-db"], env=lab.env)
    assert steal.returncode == 0, f"make steal-db failed:\n{steal.stdout}\n{steal.stderr}"
    assert STOLEN_DB.is_file()

    reset = run(["make", "--no-print-directory", "reset"], env=lab.env, timeout=600)
    assert reset.returncode == 0, f"make reset failed:\n{reset.stdout}\n{reset.stderr}"
    assert f"network {lab.project}_lab is isolated" in reset.stderr, reset.stderr

    # A copy stolen before the reset is not this lab's database: an exploit run on it would
    # report on data the lab no longer holds. The reset throws it away.
    assert not STOLEN_DB.exists(), "make reset left a stale stolen copy"
    exploit = run([sys.executable, "exploits/a04-password-hashing.py"], env=lab.env)
    assert exploit.returncode == _harness.EXIT_UNREACHABLE, exploit.stdout + exploit.stderr
    assert "make steal-db" in exploit.stderr

    with httpx.Client(base_url=f"http://127.0.0.1:{lab.port}", timeout=10) as client:
        stack_login(client, "alice", seed.SEED_PASSWORDS["alice"])
        page = client.get("/invoices/1").text
        assert marker not in page
        assert seed.COMMENTS[0][2] in page


@pytest.mark.docker
def test_make_mail_shows_reset_links_that_a_stolen_database_lacks(lab: Lab) -> None:
    with httpx.Client(base_url=f"http://127.0.0.1:{lab.port}", timeout=10) as client:
        match = CSRF.search(client.get("/reset").text)
        assert match
        # bob: the account a07-reset-token attacks, so a link left open here is his too.
        data = {"username": "bob", "csrf_token": match[1]}
        assert client.post("/reset", data=data).status_code == HTTPStatus.FOUND
    mail = run(["make", "--no-print-directory", "mail"], env=lab.env)
    assert mail.returncode == 0, f"make mail failed:\n{mail.stdout}\n{mail.stderr}"
    assert "To: bob@brightledger.example" in mail.stdout
    links = RESET_LINK.findall(mail.stdout)
    assert links, mail.stdout
    steal = run(["make", "--no-print-directory", "steal-db"], env=lab.env)
    assert steal.returncode == 0, f"make steal-db failed:\n{steal.stdout}\n{steal.stderr}"
    stolen = STOLEN_DB.read_bytes()
    assert all(link.encode() not in stolen for link in links)
