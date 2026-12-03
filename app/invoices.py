"""Invoice lookups. Every page that shows, changes or searches invoices finds them here."""

import sqlite3

# The invoice search's columns and tables.
COLUMNS = "i.id, i.number, i.customer, i.amount_cents, i.status, i.issued_on, u.username AS owner"
TABLES = "invoices i JOIN users u ON u.id = i.owner_id"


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


def search_invoices(db: sqlite3.Connection, user: sqlite3.Row, term: str) -> list[sqlite3.Row]:
    """The invoices whose customer or number contains ``term``, among those the user may
    see: their own, or every invoice for an admin."""
    # The user's ID and role, and the term, are formatted into the SQL text: a quote in the
    # term ends the LIKE string, and whatever follows it is read as SQL.
    owner = f"(i.owner_id = {user['id']} OR '{user['role']}' = 'admin')"
    terms = f"(i.customer LIKE '%{term}%' OR i.number LIKE '%{term}%')"
    # VULNERABLE (a05-sqli): the search term is pasted into the SQL text. Do not copy.
    found = db.execute(f"SELECT {COLUMNS} FROM {TABLES} WHERE {owner} AND {terms} ORDER BY i.id")
    return found.fetchall()
