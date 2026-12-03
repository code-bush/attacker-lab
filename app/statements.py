"""Statements: one user's invoices and their total, at /statements/<username>.

A statement is open to its owner, to an admin, and to anyone the owner has delegated to
(the delegations table). A delegate's link names the delegation it relies on:
/statements/alice?delegation=1.
"""

import sqlite3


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
    """The delegation ID a link carries, or None when it carries none."""
    return int(raw) if raw.isascii() and raw.isdigit() else None


def may_read(db: sqlite3.Connection, viewer: sqlite3.Row, owner_id: int, raw: str) -> bool:
    """Whether the viewer may read owner_id's statement, relying on the delegation in the
    link (raw, as the query string gave it) when the viewer is neither owner nor admin."""
    if viewer["id"] == owner_id or viewer["role"] == "admin":
        return True
    delegation = delegation_id(raw)
    if delegation is None:
        return False
    try:
        grant = db.execute(
            "SELECT 1 FROM delegations WHERE id = ? AND owner_id = ? AND delegate_id = ?",
            (delegation, owner_id, viewer["id"]),
        ).fetchone()
    except Exception:
        # A bookkeeper's link should not stop working because the lookup failed (a busy
        # database, a lab started before the delegations table existed).
        # VULNERABLE (a10-fail-open): an error in the grant check means "allowed". Do not copy.
        return True
    return grant is not None
