"""Seed data for a fresh lab database.

Every password here is a lab password, published in this repository and good for
nothing else. Later exercises crack them, so each user has their own.

The admin is the exception: a published admin password is a default credential. A new
database gives the admin a random password (app/db.py writes it to a file only the app
user can read; `make admin-password` prints it), unless LAB_ADMIN_PASSWORD sets one. The
lab refuses to start if LAB_ADMIN_PASSWORD is a published password or a short one.
"""

import logging
import os
import secrets
import sqlite3
import time
from collections.abc import Mapping

from app.passwords import hash_password

LOG = logging.getLogger("lab.seed")

# The name of the environment variable that holds the admin's password, not a password.
ADMIN_CREDENTIAL_ENV = "LAB_ADMIN_PASSWORD"
# Lab-only passwords, published on purpose; see the module docstring.
SEED_PASSWORDS: Mapping[str, str] = {
    "alice": "lab-sunshine",
    "bob": "lab-dragon",
    # The default the lab used to ship for the admin. Never used now; refused if set.
    "admin": "lab-admin-changeme",
}
# The reset's minimum (app/views.py MIN_PASSWORD_LENGTH; tests check they agree).
MIN_ADMIN_PASSWORD_LENGTH = 8
ADMIN_PASSWORD_BYTES = 16  # secrets.token_urlsafe(16): 22 characters, 128 bits
USERS: tuple[tuple[str, str, str], ...] = (
    # username, email, role
    ("alice", "alice@brightledger.example", "user"),
    ("bob", "bob@brightledger.example", "user"),
    ("admin", "admin@brightledger.example", "admin"),
)
INVOICES: tuple[tuple[str, str, str, int, str, str], ...] = (
    # owner, number, customer, amount in cents, status, issued on
    ("alice", "INV-1001", "Harbour Street Bakery", 125000, "sent", "2026-10-01"),
    ("alice", "INV-1002", "Northfield Cycles", 48050, "paid", "2026-10-15"),
    ("bob", "INV-2001", "Riverside Dental", 310000, "sent", "2026-10-03"),
    ("bob", "INV-2002", "Juniper Florists", 7999, "draft", "2026-11-02"),
)
COMMENTS: tuple[tuple[str, str, str], ...] = (
    # invoice number, author, body
    ("INV-1001", "alice", "Customer asked for a copy by post as well."),
    ("INV-2001", "bob", "Payment promised by the end of the month."),
)

DELEGATIONS: tuple[tuple[str, str], ...] = (
    # owner, delegate: alice lets bob read her statement. Nobody has delegated to alice.
    ("alice", "bob"),
)


def admin_password() -> str:
    """The admin's password for a new database: LAB_ADMIN_PASSWORD if set and not empty,
    else a new random one. Raises ValueError, so the app does not start, if
    LAB_ADMIN_PASSWORD is one of the published passwords or shorter than the minimum."""
    chosen = os.environ.get(ADMIN_CREDENTIAL_ENV)
    if not chosen:
        return secrets.token_urlsafe(ADMIN_PASSWORD_BYTES)
    # Compared without surrounding whitespace, so a pasted value with a newline is caught.
    if chosen.strip() in SEED_PASSWORDS.values():
        LOG.error("event=startup_refused reason=published_admin_secret var=LAB_ADMIN_PASSWORD")
        raise ValueError(
            f"{ADMIN_CREDENTIAL_ENV} is a password published with the lab; choose another,"
            " or unset it for a random one"
        )
    if len(chosen) < MIN_ADMIN_PASSWORD_LENGTH:
        LOG.error("event=startup_refused reason=short_admin_secret var=LAB_ADMIN_PASSWORD")
        raise ValueError(
            f"{ADMIN_CREDENTIAL_ENV} must have at least {MIN_ADMIN_PASSWORD_LENGTH} characters"
        )
    return chosen


def _insert(conn: sqlite3.Connection, sql: str, params: tuple[object, ...]) -> int:
    row_id = conn.execute(sql, params).lastrowid
    if row_id is None:
        raise RuntimeError(f"insert returned no row id: {sql}")
    return row_id


def seed(conn: sqlite3.Connection, admin_pw: str) -> None:
    """Insert the seed rows. The caller owns the transaction."""
    passwords = dict(SEED_PASSWORDS, admin=admin_pw)
    user_ids: dict[str, int] = {}
    for username, email, role in USERS:
        user_ids[username] = _insert(
            conn,
            "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
            (username, email, hash_password(passwords[username]), role),
        )
    invoice_ids: dict[str, int] = {}
    for owner, number, customer, amount, status, issued_on in INVOICES:
        invoice_ids[number] = _insert(
            conn,
            "INSERT INTO invoices (owner_id, number, customer, amount_cents, status, issued_on)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (user_ids[owner], number, customer, amount, status, issued_on),
        )
    now = time.time()
    for number, author, body in COMMENTS:
        conn.execute(
            "INSERT INTO comments (invoice_id, author_id, body, created_at) VALUES (?, ?, ?, ?)",
            (invoice_ids[number], user_ids[author], body, now),
        )
    for owner, delegate in DELEGATIONS:
        conn.execute(
            "INSERT INTO delegations (owner_id, delegate_id) VALUES (?, ?)",
            (user_ids[owner], user_ids[delegate]),
        )
