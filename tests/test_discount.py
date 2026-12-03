"""a06-discount's fix: the server prices the payment; the browser's total is only compared.

The amount comes from the invoice and the discount code, worked out on the server
(app/payments.py discounted_total). The pay form still sends the total its script showed,
and a payment goes through only when that total is the server's: a tampered total or an
unknown code is refused with nothing recorded, and logged.
"""

import logging
from http import HTTPStatus
from pathlib import Path

import pytest
from flask import Flask

from app import create_app
from app.payments import DISCOUNT_CODES, discounted_total
from app.views import PAYMENT_REFUSED, TOTAL_CHANGED, UNKNOWN_CODE
from tests.conftest import REPO
from tests.test_app import PORT, LabClient, invoice_id, pay, payments_of, signed_in

AMOUNT = 125000  # INV-1001, alice's sent invoice in the seed


@pytest.fixture
def app(tmp_path: Path) -> Flask:
    app = create_app({"DATABASE": str(tmp_path / "lab.db"), "LAB_PORT": PORT})
    app.test_client_class = LabClient
    return app


def is_waiting(app: Flask, number: str) -> bool:
    page = signed_in(app, "alice").get(f"/invoices/{invoice_id(app, number)}")
    return 'id="pay-form"' in page.get_data(as_text=True)


@pytest.mark.parametrize(
    ("code", "total"),
    [
        ("", 1),
        ("", 0),
        ("", AMOUNT - 1),
        ("", AMOUNT + 1),
        ("LAB10", 1),
        ("LAB10", AMOUNT),  # the code typed, the full price sent: not the price shown
        ("LAB10", 100000),
    ],
)
def test_a_tampered_total_is_refused(
    app: Flask, caplog: pytest.LogCaptureFixture, code: str, total: int
) -> None:
    alice = signed_in(app, "alice")
    with caplog.at_level(logging.WARNING, logger="lab.security"):
        response = pay(alice, invoice_id(app, "INV-1001"), code, total)
    assert response.status_code == HTTPStatus.BAD_REQUEST
    page = response.get_data(as_text=True)
    assert PAYMENT_REFUSED in page
    assert TOTAL_CHANGED in page
    assert payments_of(app, "INV-1001") == []
    assert is_waiting(app, "INV-1001")
    assert any("reason=total_mismatch" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("code", ["LAB100", "LAB1", "FREE", "lab10x", "CONSTRUCTOR"])
def test_an_unknown_code_is_refused(
    app: Flask, caplog: pytest.LogCaptureFixture, code: str
) -> None:
    alice = signed_in(app, "alice")
    with caplog.at_level(logging.WARNING, logger="lab.security"):
        # The full amount: what the form's script sends for a code it does not know.
        response = pay(alice, invoice_id(app, "INV-1001"), code, AMOUNT)
    assert response.status_code == HTTPStatus.BAD_REQUEST
    page = response.get_data(as_text=True)
    assert PAYMENT_REFUSED in page
    assert UNKNOWN_CODE in page
    assert payments_of(app, "INV-1001") == []
    assert is_waiting(app, "INV-1001")
    assert any("reason=unknown_code" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("typed", ["LAB10", "lab10", "  Lab10 "])
def test_a_valid_code_pays_the_discounted_total(app: Flask, typed: str) -> None:
    alice = signed_in(app, "alice")
    response = pay(alice, invoice_id(app, "INV-1001"), typed, 112500)
    assert response.status_code == HTTPStatus.FOUND
    assert payments_of(app, "INV-1001") == [(112500, "LAB10")]
    assert not is_waiting(app, "INV-1001")


def test_no_code_pays_the_full_amount(app: Flask) -> None:
    alice = signed_in(app, "alice")
    response = pay(alice, invoice_id(app, "INV-1001"), "", AMOUNT)
    assert response.status_code == HTTPStatus.FOUND
    assert payments_of(app, "INV-1001") == [(AMOUNT, None)]


@pytest.mark.parametrize(
    ("amount", "code", "expected"),
    [
        (125000, "", 125000),
        (125000, "LAB10", 112500),
        (7999, "LAB10", 7199),  # 7199.1 rounded down
        (1, "LAB10", 0),
        (0, "LAB10", 0),
        (125000, "NOPE", None),
    ],
)
def test_discounted_total(amount: int, code: str, expected: int | None) -> None:
    assert discounted_total(amount, code) == expected


def test_the_preview_script_rounds_as_the_server_does() -> None:
    """The form's preview must agree with the server, or honest payments would be refused:
    both take the percentage off and round down to a whole penny."""
    script = (REPO / "app" / "static" / "pay.js").read_text(encoding="utf-8")
    assert "Math.floor((amountCents * (100 - percent)) / 100)" in script
    assert "Object.hasOwn(discounts, typed)" in script
    assert dict(DISCOUNT_CODES) == {"LAB10": 10}
