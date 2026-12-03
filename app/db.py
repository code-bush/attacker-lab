"""SQLite access: one connection per request, and the schema and seed on first start."""

import logging
import os
import sqlite3
from importlib import resources
from pathlib import Path

from flask import current_app, g

from app.seed import seed
from app.settings import setting_str

LOG = logging.getLogger("lab.db")
# The admin's first password, next to the database: /data/admin-password in the lab.
ADMIN_SIGN_IN_FILE = "admin-password"


def connect(path: str, *, one_transaction: bool = False) -> sqlite3.Connection:
    """one_transaction=True opens with autocommit=False: a transaction is always open, and
    executescript runs inside it instead of committing first."""
    if one_transaction:
        conn = sqlite3.connect(path, timeout=10, autocommit=False)
    else:
        conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db() -> sqlite3.Connection:
    """The current request's connection, opened on first use."""
    if "db" not in g:
        g.db = connect(setting_str(current_app, "DATABASE"))
    conn: sqlite3.Connection = g.db
    return conn


def close_db(_exc: BaseException | None = None) -> None:
    conn: sqlite3.Connection | None = g.pop("db", None)
    if conn is not None:
        conn.close()


def is_initialised(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users'"
    ).fetchone()
    return row is not None


def admin_password_path(database: str) -> Path:
    return Path(database).with_name(ADMIN_SIGN_IN_FILE)


def write_admin_password(path: Path, password: str) -> None:
    """Write the admin's first password to a file only its owner, the app user, can read
    (0600). Never through a symlink, and made 0600 even if the file was there before."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(password + "\n")


def init_db(path: str, admin_password: str) -> None:
    """Create the schema and seed data, unless the database already has them. A new
    database's admin password goes to admin_password_path(path), once."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    schema = resources.files("app").joinpath("schema.sql").read_text(encoding="utf-8")
    # autocommit=False keeps one transaction open throughout, executescript included, so
    # the schema and the seed rows land together or not at all.
    conn = connect(path, one_transaction=True)
    try:
        if is_initialised(conn):
            LOG.info("database %s already initialised", path)
            return
        conn.executescript(schema)
        seed(conn, admin_password)
        # Written before the commit: a database whose admin sign-in is lost is never kept.
        write_admin_password(admin_password_path(path), admin_password)
        conn.commit()
        LOG.info("database %s created and seeded; `make admin-password` for the admin", path)
    finally:
        # Closing without a commit rolls back, so a failed seed leaves no half-built database.
        conn.close()
