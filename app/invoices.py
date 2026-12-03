"""Invoice lookups. Every page that shows, changes or searches invoices finds them here."""

import sqlite3

# Escapes LIKE's wildcards in a search term (the ESCAPE clause names it).
LIKE_ESCAPE = "\\"


def get_invoice(db: sqlite3.Connection, invoice_id: int, user: sqlite3.Row) -> sqlite3.Row | None:
    """The invoice with this ID and its owner's username, if ``user`` may see it: they own
    it, or they are an admin. None otherwise, exactly as for an invoice that does not exist,
    so nobody can tell "not yours" from "no such invoice".

    The ownership rule is part of the query, so every caller gets it.
    """
    return db.execute(
        "SELECT i.id, i.owner_id, i.number, i.customer, i.amount_cents, i.status, i.issued_on,"
        " u.username AS owner FROM invoices i JOIN users u ON u.id = i.owner_id"
        " WHERE i.id = ? AND (i.owner_id = ? OR ? = 'admin')",
        (invoice_id, user["id"], user["role"]),
    ).fetchone()


def contains_pattern(term: str) -> str:
    """A LIKE pattern for values that contain ``term`` as typed: its ``%`` and ``_`` match
    only themselves, not any characters."""
    escaped = (
        term.replace(LIKE_ESCAPE, LIKE_ESCAPE * 2)
        .replace("%", LIKE_ESCAPE + "%")
        .replace("_", LIKE_ESCAPE + "_")
    )
    return "%" + escaped + "%"


def search_invoices(db: sqlite3.Connection, user: sqlite3.Row, term: str) -> list[sqlite3.Row]:
    """The invoices whose customer or number contains ``term``, among those the user may
    see: their own, or every invoice for an admin.

    The SQL text is fixed. The user and the term travel separately as ``?`` parameters,
    so the database never reads them as SQL."""
    pattern = contains_pattern(term)
    return db.execute(
        "SELECT i.id, i.number, i.customer, i.amount_cents, i.status, i.issued_on,"
        " u.username AS owner FROM invoices i JOIN users u ON u.id = i.owner_id"
        " WHERE (i.owner_id = ? OR ? = 'admin')"
        " AND (i.customer LIKE ? ESCAPE '\\' OR i.number LIKE ? ESCAPE '\\') ORDER BY i.id",
        (user["id"], user["role"], pattern, pattern),
    ).fetchall()
