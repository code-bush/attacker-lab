"""Invoice lookups. Every page that shows or changes one invoice finds it here."""

import sqlite3


def get_invoice(db: sqlite3.Connection, invoice_id: int) -> sqlite3.Row | None:
    """The invoice with this ID and its owner's username, or None if there is none."""
    return db.execute(
        "SELECT i.id, i.owner_id, i.number, i.customer, i.amount_cents, i.status, i.issued_on,"
        " u.username AS owner FROM invoices i JOIN users u ON u.id = i.owner_id"
        # VULNERABLE (a01-idor): looks the invoice up by ID alone, whoever asks. Do not copy.
        " WHERE i.id = ?",
        (invoice_id,),
    ).fetchone()
