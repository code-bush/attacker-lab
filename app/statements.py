"""Statements: one user's invoices and their total, at /statements/<username>.

A statement is open to its owner, to an admin, and to anyone the owner has delegated to
(the delegations table). A delegate's link names the delegation it relies on:
/statements/alice?delegation=1.

The check fails closed. The delegation ID is validated before it reaches the database, and
an error while looking the grant up refuses (and is logged as a security event): a check
that cannot answer says no.
"""

import re
import sqlite3

from app.security import SECURITY_LOG

# A delegation ID as SQLite stores one: a positive integer, no leading zeros, ASCII digits.
DELEGATION_ID = re.compile(r"[1-9][0-9]{0,18}")
# The largest integer SQLite stores (and sqlite3 binds): 2**63 - 1.
MAX_ID = 2**63 - 1


def owner_named(db: sqlite3.Connection, username: str) -> sqlite3.Row | None:
    return db.execute("SELECT id, username FROM users WHERE username = ?", (username,)).fetchone()


def invoices_of(db: sqlite3.Connection, owner_id: int) -> list[sqlite3.Row]:
    return db.execute(
        "SELECT number, customer, amount_cents, status, issued_on FROM invoices"
        " WHERE owner_id = ? ORDER BY id",
        (owner_id,),
    ).fetchall()


def shared_with(db: sqlite3.Connection, delegate_id: int) -> list[sqlite3.Row]:
    """The statements delegated to this user: (delegation id, owner's username)."""
    return db.execute(
        "SELECT d.id, u.username FROM delegations d JOIN users u ON u.id = d.owner_id"
        " WHERE d.delegate_id = ? ORDER BY d.id",
        (delegate_id,),
    ).fetchall()


def delegation_id(raw: str) -> int | None:
    """The delegation ID a link carries, or None unless it is a valid one."""
    if not DELEGATION_ID.fullmatch(raw):
        return None
    value = int(raw)
    return value if value <= MAX_ID else None


def may_read(db: sqlite3.Connection, viewer: sqlite3.Row, owner_id: int, raw: str) -> bool:
    """Whether the viewer may read owner_id's statement, relying on the delegation in the
    link (raw, as the query string gave it) when the viewer is neither owner nor admin.
    Anything but a grant found in the database is a no."""
    if viewer["id"] == owner_id or viewer["role"] == "admin":
        return True
    if not raw:
        return False
    delegation = delegation_id(raw)
    if delegation is None:
        # Logged by length only: the value is whatever the client sent.
        SECURITY_LOG.warning(
            "event=delegation_refused reason=malformed_id user_id=%d length=%d",
            viewer["id"],
            len(raw),
        )
        return False
    try:
        grant = db.execute(
            "SELECT 1 FROM delegations WHERE id = ? AND owner_id = ? AND delegate_id = ?",
            (delegation, owner_id, viewer["id"]),
        ).fetchone()
    except (sqlite3.Error, OverflowError) as exc:
        # Fail closed. Any other exception propagates: a generic 500, and still no statement.
        SECURITY_LOG.error(
            "event=permission_check_failed check=statement user_id=%d error=%s",
            viewer["id"],
            type(exc).__name__,
        )
        return False
    return grant is not None
