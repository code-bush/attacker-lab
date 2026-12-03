"""Invoice payments, and the discount codes a payment may carry.

There is no real payment here: no card, no bank, no money. Paying an invoice records a
payment row with an amount and marks the invoice paid, and that is all.
"""

import sqlite3
import time
from collections.abc import Mapping

# Published discount codes and the percentage each takes off. The invoice page shows them,
# and its script (app/static/pay.js) uses them to show the total before paying.
DISCOUNT_CODES: Mapping[str, int] = {"LAB10": 10}
MAX_CODE_LENGTH = 32


def normalise_code(text: str) -> str:
    """A discount code as typed, without surrounding space, in upper case."""
    return text.strip().upper()


def discounted_total(amount_cents: int, code: str) -> int | None:
    """What a payment of the invoice amount with this code (normalised, or "" for none)
    comes to, in whole pence rounded down. None for a code that is not on the list.

    The server works the total out from the invoice and the code; whatever total a browser
    sends is at most a claim to compare with it."""
    if not code:
        return amount_cents
    percent = DISCOUNT_CODES.get(code)
    if percent is None:
        return None
    return amount_cents * (100 - percent) // 100


def record_payment(
    db: sqlite3.Connection, invoice_id: int, user_id: int, amount_cents: int, code: str | None
) -> bool:
    """Record a payment of amount_cents for a sent invoice and mark it paid. False, with
    nothing recorded, if the invoice is not (or no longer) waiting for payment."""
    with db:
        # Marking the invoice paid is the check: of two payments for one invoice, only one
        # gets a row back.
        marked = db.execute(
            "UPDATE invoices SET status = 'paid' WHERE id = ? AND status = 'sent' RETURNING id",
            (invoice_id,),
        ).fetchone()
        if marked is None:
            return False
        db.execute(
            "INSERT INTO payments (invoice_id, paid_by, amount_cents, discount_code, paid_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (invoice_id, user_id, amount_cents, code, time.time()),
        )
    return True


def payment_for(db: sqlite3.Connection, invoice_id: int) -> sqlite3.Row | None:
    """The invoice's payment, if it has one."""
    return db.execute(
        "SELECT amount_cents, discount_code, paid_at FROM payments WHERE invoice_id = ?"
        " ORDER BY id DESC LIMIT 1",
        (invoice_id,),
    ).fetchone()
