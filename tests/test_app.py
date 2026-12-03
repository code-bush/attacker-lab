"""The lab app, through Flask's test client (no Docker), and its reset through the stack."""

import contextlib
import re
import sqlite3
from collections.abc import Generator, Iterator
from http import HTTPStatus
from pathlib import Path
from typing import Any

import httpx
import pytest
from flask import Flask
from flask.testing import FlaskClient
from werkzeug.test import TestResponse

from app import BANNER, create_app, seed
from app.passwords import hash_password, verify_password
from app.settings import setting_str
from app.views import LOGIN_FAILED, MAX_FAILED_LOGINS, RESET_SENT
from exploits import _harness
from tests.conftest import Lab, run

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


def signed_in(app: Flask, username: str) -> LabClient:
    client = app.test_client()
    assert isinstance(client, LabClient)
    password = seed.SEED_PASSWORDS[username]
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
    (
        "/invoices/<int:invoice_id>/comments",
        "/invoices/1/comments",
        "alice",
        HTTPStatus.METHOD_NOT_ALLOWED,
    ),
    ("/admin", "/admin", "admin", HTTPStatus.OK),
    ("/admin", "/admin", "alice", HTTPStatus.FORBIDDEN),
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


def test_account_locks_after_repeated_failures(app: Flask, client: LabClient) -> None:
    for _ in range(MAX_FAILED_LOGINS):
        assert client.login("bob", "wrong-guess").status_code == HTTPStatus.UNAUTHORIZED
    assert client.login("bob", seed.SEED_PASSWORDS["bob"]).status_code == HTTPStatus.UNAUTHORIZED
    with database(app) as conn:
        row = conn.execute("SELECT locked_until FROM users WHERE username = 'bob'").fetchone()
    assert row["locked_until"] is not None


def test_login_starts_a_new_session(client: LabClient) -> None:
    before = client.csrf()
    client.login("alice", seed.SEED_PASSWORDS["alice"])
    assert client.csrf("/invoices") != before


def test_post_without_csrf_token_is_refused(client: LabClient) -> None:
    client.get("/login")
    response = client.post("/login", data={"username": "alice", "password": "x"})
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert BANNER in response.get_data(as_text=True)


def test_invoices_are_visible_to_owner_and_admin_only(app: Flask) -> None:
    with database(app) as conn:
        bobs = conn.execute(
            "SELECT i.id FROM invoices i JOIN users u ON u.id = i.owner_id WHERE u.username = 'bob'"
        ).fetchall()
    assert bobs
    alice, bob, admin = (signed_in(app, name) for name in ("alice", "bob", "admin"))
    for row in bobs:
        assert alice.get(f"/invoices/{row['id']}").status_code == HTTPStatus.NOT_FOUND
        assert bob.get(f"/invoices/{row['id']}").status_code == HTTPStatus.OK
        assert admin.get(f"/invoices/{row['id']}").status_code == HTTPStatus.OK
    assert "INV-2001" in admin.get("/invoices").get_data(as_text=True)
    assert alice.get("/admin").status_code == HTTPStatus.FORBIDDEN


def test_comments_are_stored_and_escaped(app: Flask) -> None:
    alice = signed_in(app, "alice")
    token = alice.csrf("/invoices/1")
    body = "<script>alert('x')</script> paid?"
    response = alice.post("/invoices/1/comments", data={"body": body, "csrf_token": token})
    assert response.status_code == HTTPStatus.FOUND
    page = alice.get("/invoices/1").get_data(as_text=True)
    assert "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt; paid?" in page
    assert "<script>alert" not in page
    bob = signed_in(app, "bob")
    token = bob.csrf("/invoices")
    denied = bob.post("/invoices/1/comments", data={"body": "hi", "csrf_token": token})
    assert denied.status_code == HTTPStatus.NOT_FOUND


def reset_link(app: Flask, email: str) -> str:
    with database(app) as conn:
        row = conn.execute(
            "SELECT body FROM outbox WHERE recipient = ? ORDER BY id DESC", (email,)
        ).fetchone()
    assert row is not None, f"no reset mail for {email}"
    match = re.search(r"http://127\.0\.0\.1:\d+(/reset/\S+)", row["body"])
    assert match, row["body"]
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
        stored = conn.execute("SELECT token_hash FROM password_resets").fetchone()["token_hash"]
    assert path.rsplit("/", 1)[1] != stored, "reset tokens are stored in the clear"


def test_reset_for_unknown_user_says_the_same(app: Flask, client: LabClient) -> None:
    token = client.csrf("/reset")
    client.post("/reset", data={"username": "nobody", "csrf_token": token})
    assert RESET_SENT in client.get("/reset").get_data(as_text=True)
    with database(app) as conn:
        assert conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 0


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
    monkeypatch.setenv(seed.ADMIN_PASSWORD_ENV, "lab-admin-from-env")
    app = create_app({"DATABASE": str(tmp_path / "lab.db"), "LAB_PORT": PORT})
    app.test_client_class = LabClient
    client = app.test_client()
    assert isinstance(client, LabClient)
    assert (
        client.login("admin", seed.SEED_PASSWORDS["admin"]).status_code == HTTPStatus.UNAUTHORIZED
    )
    assert client.login("admin", "lab-admin-from-env").status_code == HTTPStatus.FOUND
    assert _harness.admin_password() == "lab-admin-from-env"


def test_admin_password_defaults_to_the_seed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(seed.ADMIN_PASSWORD_ENV, raising=False)
    assert seed.admin_password() == seed.SEED_PASSWORDS["admin"]
    assert _harness.admin_password() == seed.SEED_PASSWORDS["admin"]
    assert seed.SEED_PASSWORDS["admin"] == _harness.SEED_ADMIN_PASSWORD


def test_passwords_are_salted_scrypt() -> None:
    first, second = hash_password("lab-sunshine"), hash_password("lab-sunshine")
    assert first != second
    assert first.startswith("scrypt$")
    assert verify_password("lab-sunshine", first)
    assert not verify_password("lab-sunshin", first)


def test_database_is_created_once(app: Flask) -> None:
    with database(app) as conn:
        conn.execute(
            "INSERT INTO outbox (recipient, subject, body, created_at) VALUES"
            " ('x@example.test', 's', 'b', 0)"
        )
    again = create_app({"DATABASE": setting_str(app, "DATABASE"), "LAB_PORT": PORT})
    with database(again) as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == len(seed.USERS)
        assert conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 1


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

    reset = run(["make", "--no-print-directory", "reset"], env=lab.env, timeout=600)
    assert reset.returncode == 0, f"make reset failed:\n{reset.stdout}\n{reset.stderr}"
    assert f"network {lab.project}_lab is isolated" in reset.stderr, reset.stderr

    with httpx.Client(base_url=f"http://127.0.0.1:{lab.port}", timeout=10) as client:
        stack_login(client, "alice", seed.SEED_PASSWORDS["alice"])
        page = client.get("/invoices/1").text
        assert marker not in page
        assert seed.COMMENTS[0][2] in page
