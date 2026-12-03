"""a02-default-creds: no published admin password. A new database gives the admin a random
one, kept as a hash in users and once in plain text in a 0600 file next to the database.
LAB_ADMIN_PASSWORD may set it, but never to a published password or a short one.

No test prints the admin password: comparisons are made outside the assert."""

import logging
import stat
from http import HTTPStatus
from pathlib import Path
from typing import cast

import pytest
from flask import Flask

from app import create_app, db, seed
from app.passwords import verify_password
from app.settings import setting_str
from app.views import LOGIN_FAILED, MIN_PASSWORD_LENGTH
from tests.test_app import PORT, LabClient, database, password_of

PUBLISHED = seed.SEED_PASSWORDS["admin"]
OWNER_ONLY = 0o600  # rw------- for the app user


def new_app(tmp_path: Path, name: str = "lab.db") -> Flask:
    app = create_app({"DATABASE": str(tmp_path / name), "LAB_PORT": PORT})
    app.test_client_class = LabClient
    return app


@pytest.fixture
def app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Flask:
    monkeypatch.delenv(seed.ADMIN_CREDENTIAL_ENV, raising=False)
    return new_app(tmp_path)


def client_for(app: Flask) -> LabClient:
    client = app.test_client()
    assert isinstance(client, LabClient)
    return client


def admin_hash(app: Flask) -> str:
    with database(app) as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE username = 'admin'").fetchone()
    stored: str = row["password_hash"]
    return stored


def test_a_new_database_has_no_published_admin_password(app: Flask) -> None:
    published_works = verify_password(PUBLISHED, admin_hash(app))
    assert not published_works
    response = client_for(app).login("admin", PUBLISHED)
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert LOGIN_FAILED in response.get_data(as_text=True)


def test_the_admin_password_file_is_0600_and_holds_the_admin_password(app: Flask) -> None:
    path = db.admin_password_path(setting_str(app, "DATABASE"))
    assert path.name == "admin-password"
    assert stat.S_IMODE(path.stat().st_mode) == OWNER_ONLY
    password = password_of(app, "admin")
    long_enough = len(password) >= 2 * MIN_PASSWORD_LENGTH
    matches = verify_password(password, admin_hash(app))
    assert long_enough
    assert matches
    assert client_for(app).login("admin", password).status_code == HTTPStatus.FOUND


def test_each_new_database_gets_its_own_admin_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(seed.ADMIN_CREDENTIAL_ENV, raising=False)
    first = password_of(new_app(tmp_path / "one"), "admin")
    second = password_of(new_app(tmp_path / "two"), "admin")
    same = first == second
    assert not same


def test_the_file_is_written_once_and_holds_no_more_than_the_password(app: Flask) -> None:
    path = db.admin_password_path(setting_str(app, "DATABASE"))
    before = path.read_bytes()
    # A restart opens the existing database: no new password, no new file.
    new_app(Path(setting_str(app, "DATABASE")).parent)
    unchanged = path.read_bytes() == before
    assert unchanged
    assert before.count(b"\n") == 1


def test_the_database_holds_only_the_hash(app: Flask) -> None:
    password = password_of(app, "admin")
    with database(app) as conn:
        dump = "\n".join(conn.iterdump())
    in_dump = password in dump
    assert not in_dump


@pytest.mark.parametrize(
    "value",
    [PUBLISHED, *(p for u, p in seed.SEED_PASSWORDS.items() if u != "admin"), "lab-x"],
    ids=["published-default", "alice-seed", "bob-seed", "too-short"],
)
def test_startup_refuses_a_published_or_short_admin_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, value: str
) -> None:
    monkeypatch.setenv(seed.ADMIN_CREDENTIAL_ENV, value)
    with caplog.at_level(logging.ERROR), pytest.raises(ValueError, match="LAB_ADMIN_PASSWORD"):
        new_app(tmp_path)
    assert any("event=startup_refused" in r.getMessage() for r in caplog.records)
    # Refused before anything was created.
    assert not (tmp_path / "lab.db").exists()
    assert not db.admin_password_path(str(tmp_path / "lab.db")).exists()


def test_a_chosen_admin_password_is_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    chosen = "lab-admin-chosen-by-reader"
    monkeypatch.setenv(seed.ADMIN_CREDENTIAL_ENV, chosen)
    app = new_app(tmp_path)
    assert client_for(app).login("admin", chosen).status_code == HTTPStatus.FOUND
    assert client_for(app).login("admin", PUBLISHED).status_code == HTTPStatus.UNAUTHORIZED


def test_the_minimum_matches_the_reset() -> None:
    assert seed.MIN_ADMIN_PASSWORD_LENGTH == MIN_PASSWORD_LENGTH


def test_the_admin_password_is_not_kept_in_the_config(app: Flask) -> None:
    password = password_of(app, "admin")
    values = cast("dict[str, object]", app.config).values()
    in_config = password in {str(value) for value in values}
    assert "ADMIN_PASSWORD" not in app.config
    assert not in_config


def test_a_pasted_published_password_is_refused_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(seed.ADMIN_CREDENTIAL_ENV, PUBLISHED + "\n")
    with pytest.raises(ValueError, match="published"):
        new_app(tmp_path)
