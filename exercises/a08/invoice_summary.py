"""A sample invoice export plugin for the lab, signed for the lab's plugin key.

Install it on /admin/plugins with its signature, invoice_summary.py.sig. Each invoice page
then has an export link that shows the invoice as one line of text.
"""


def render(invoice: dict[str, object]) -> str:
    amount = invoice["amount_cents"]
    pounds = f"{amount / 100:.2f}" if isinstance(amount, int) else "?"
    return (
        f"{invoice['number']} | {invoice['customer']} | GBP {pounds} | {invoice['status']}"
        f" | issued {invoice['issued_on']}\n"
    )
