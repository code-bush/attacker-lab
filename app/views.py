"""Brightledger's pages: sign-in, invoices and their search, comments, payments, URL import,
statements, password reset and admin."""

import hashlib
import math
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import cast

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    flash,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask.typing import ResponseReturnValue
from werkzeug.wrappers import Response as BaseResponse

from app import mailbox, plugins, sessions, statements, url_import
from app.db import get_db
from app.invoices import get_invoice, search_invoices
from app.passwords import (
    DUMMY_HASH,
    INVALIDATED,
    hash_password,
    is_usable,
    needs_rehash,
    verify_password,
)
from app.payments import (
    DISCOUNT_CODES,
    MAX_CODE_LENGTH,
    discounted_total,
    normalise_code,
    payment_for,
    record_payment,
)
from app.security import (
    SECURITY_LOG,
    admin_required,
    csrf_token,
    current_user,
    login_required,
)
from app.settings import (
    CLIENT_WINDOW_SECONDS,
    LOCKOUT_SECONDS,
    MAX_CLIENT_FAILURES,
    MAX_FAILED_LOGINS,
    setting,
    setting_str,
)

bp = Blueprint("lab", __name__)

RESET_TOKEN_SECONDS = 15 * 60
MIN_PASSWORD_LENGTH = 8
MAX_COMMENT_LENGTH = 2000
MAX_SEARCH_LENGTH = 200
IMPORT_FAILED = "Could not import an invoice from that URL."
LOGIN_FAILED = "Wrong username or password, or the account is locked for a while."
LOGIN_THROTTLED = "Too many failed sign-ins from your address. Try again in {minutes} minutes."
RESET_SENT = "If that account exists, a reset link is on its way."
RESET_SUBJECT = "Reset your Brightledger password"
PAYMENT_REFUSED = "That payment was refused; nothing was paid."
NOT_PAYABLE = "This invoice is not waiting for payment."
UNKNOWN_CODE = "That discount code is not one we know."
TOTAL_CHANGED = "The total sent is not the total for this invoice; check it and pay again."
# A total in pence, as the pay form sends it: digits only, at most nine of them.
TOTAL_CENTS = re.compile(r"[0-9]{1,9}")
PLUGIN_REFUSED = "That plugin was refused; nothing was installed."
UNSIGNED_PLUGIN = "It needs a valid signature from the lab plugin key."


@bp.get("/healthz")
def healthz() -> Response:
    return Response("ok\n", content_type="text/plain; charset=utf-8")


@bp.get("/")
def index() -> ResponseReturnValue:
    return render_template("index.html")


@bp.route("/login", methods=["GET", "POST"])
def login() -> ResponseReturnValue:
    if request.method == "GET":
        return render_template("login.html")
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    db = get_db()
    now = time.time()
    # Per client, across every username, so spraying one password over many accounts is
    # limited too. The key is the client address the proxy reports (ProxyFix, app/__init__.py).
    client = request.remote_addr or "unknown"
    if not count_client_attempt(db, client, now):
        SECURITY_LOG.warning("event=login_throttled")
        return login_throttled(db, client, now)

    user = db.execute(
        "SELECT id, password_hash FROM users WHERE username = ?", (username,)
    ).fetchone()
    if user is None:
        verify_password(password, DUMMY_HASH)  # same cost as a real check
        SECURITY_LOG.warning("event=login_failed reason=unknown_user")
        return login_failed()

    # Lockout: the attempt is counted before the password is checked, in one statement,
    # so parallel guesses cannot share a count. No row back means the account is locked,
    # or MAX_FAILED_LOGINS attempts are already being checked.
    with db:
        attempt = db.execute(
            "UPDATE users SET failed_logins = failed_logins + 1"
            " WHERE id = ? AND (locked_until IS NULL OR locked_until <= ?) AND failed_logins < ?"
            " RETURNING failed_logins",
            (user["id"], now, MAX_FAILED_LOGINS),
        ).fetchone()
    if attempt is None:
        verify_password(password, DUMMY_HASH)
        SECURITY_LOG.warning("event=login_failed reason=locked user_id=%d", user["id"])
        return login_failed()

    stored: str = user["password_hash"]
    if is_usable(stored):
        verified = verify_password(password, stored)
    else:
        # A hash from before scrypt (unsalted MD5) leaked with the database: whoever holds
        # the copy may know this password. It never verifies; the hash is thrown away and the
        # user signs in again after a password reset. The failure looks like any other, and
        # counts towards the lockout like any other.
        verify_password(password, DUMMY_HASH)  # same cost as a real check
        verified = False
        if stored != INVALIDATED:
            with db:
                invalidated = db.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?",
                    (INVALIDATED, user["id"], stored),
                ).rowcount
            if invalidated == 1:
                SECURITY_LOG.warning("event=legacy_hash_invalidated user_id=%d", user["id"])
    if not verified:
        lock = attempt["failed_logins"] >= MAX_FAILED_LOGINS
        if lock:
            with db:
                db.execute(
                    "UPDATE users SET failed_logins = 0, locked_until = ? WHERE id = ?",
                    (now + LOCKOUT_SECONDS, user["id"]),
                )
        SECURITY_LOG.warning(
            "event=login_failed reason=bad_password user_id=%d locked=%s", user["id"], lock
        )
        return login_failed()

    # Rehash on sign-in, the one moment the app holds the plain password: scrypt with older
    # parameters becomes current scrypt. Only if the stored hash is still the one just
    # checked, so a password reset in between is not overwritten.
    new_hash = hash_password(password) if needs_rehash(stored) else None  # slow; first
    with db:
        db.execute(
            "UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user["id"],)
        )
        # A good sign-in hands back the attempt it was counted as. It cannot hand back more,
        # so signing in to one's own account between guesses buys no extra guesses.
        db.execute(
            "UPDATE login_clients SET attempts = attempts - 1 WHERE client = ? AND attempts > 0",
            (client,),
        )
        rehashed = 0
        if new_hash is not None:
            rehashed = db.execute(
                "UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?",
                (new_hash, user["id"], stored),
            ).rowcount
    if rehashed == 1:
        SECURITY_LOG.info("event=password_rehashed user_id=%d", user["id"])
    # A new session at sign-in: nothing from before carries over, and a session ID an
    # attacker planted before sign-in is thrown away.
    session.clear()
    sessions.rotate(session)
    session["user_id"] = user["id"]
    csrf_token()
    SECURITY_LOG.info("event=login_ok user_id=%d", user["id"])
    return redirect(url_for("lab.invoices"))


def login_failed() -> ResponseReturnValue:
    flash(LOGIN_FAILED)
    return render_template("login.html"), 401


def count_client_attempt(db: sqlite3.Connection, client: str, now: float) -> bool:
    """Count one sign-in attempt for the client, before anything is checked, in one
    statement, so parallel attempts cannot share a count. A window that has ended starts
    afresh. False, and nothing counted, when the client is at MAX_CLIENT_FAILURES."""
    ended = now - CLIENT_WINDOW_SECONDS
    with db:
        counted = db.execute(
            "INSERT INTO login_clients (client, attempts, window_start) VALUES (?, 1, ?)"
            " ON CONFLICT (client) DO UPDATE SET"
            " attempts = CASE WHEN window_start <= ? THEN 1 ELSE attempts + 1 END,"
            " window_start = CASE WHEN window_start <= ? THEN excluded.window_start"
            " ELSE window_start END"
            " WHERE window_start <= ? OR attempts < ?"
            " RETURNING attempts",
            (client, now, ended, ended, ended, MAX_CLIENT_FAILURES),
        ).fetchone()
    return counted is not None


def login_throttled(db: sqlite3.Connection, client: str, now: float) -> ResponseReturnValue:
    """429 until the client's window ends, with Retry-After. The answer is the same for
    every username, so it says nothing about which accounts exist. No password is checked
    and no thread waits: the delay is the client's to sit out."""
    row = db.execute(
        "SELECT window_start FROM login_clients WHERE client = ?", (client,)
    ).fetchone()
    start: float = row["window_start"] if row is not None else now
    retry = max(1, math.ceil(start + CLIENT_WINDOW_SECONDS - now))
    flash(LOGIN_THROTTLED.format(minutes=math.ceil(retry / 60)))
    response = make_response(render_template("login.html"), 429)
    response.headers["Retry-After"] = str(retry)
    return response


@bp.post("/logout")
def logout() -> BaseResponse:
    sessions.destroy(session)
    return redirect(url_for("lab.login"))


def visible_invoice(invoice_id: int) -> sqlite3.Row:
    """The invoice if the signed-in user may see it; 404 for someone else's, as for none."""
    user = current_user()
    invoice = get_invoice(get_db(), invoice_id, user)
    if invoice is None:
        # Not yours and does-not-exist look the same here, and to the user. A run of these
        # from one user is someone walking invoice IDs.
        SECURITY_LOG.warning(
            "event=invoice_not_found user_id=%d invoice_id=%d", user["id"], invoice_id
        )
        abort(404)
    return invoice


@bp.get("/invoices")
@login_required
def invoices() -> ResponseReturnValue:
    user = current_user()
    db = get_db()
    query = request.args.get("q", "").strip()[:MAX_SEARCH_LENGTH]
    if query:
        rows = search_invoices(db, user, query)
    else:
        # Admins see every invoice; everyone else sees their own.
        rows = db.execute(
            "SELECT i.id, i.number, i.customer, i.amount_cents, i.status, i.issued_on,"
            " u.username AS owner FROM invoices i JOIN users u ON u.id = i.owner_id"
            " WHERE i.owner_id = ? OR ? = 'admin' ORDER BY i.id",
            (user["id"], user["role"]),
        ).fetchall()
    return render_template("invoices.html", invoices=rows, query=query)


@bp.get("/invoices/<int:invoice_id>")
@login_required
def invoice(invoice_id: int) -> ResponseReturnValue:
    return invoice_page(visible_invoice(invoice_id))


def invoice_page(inv: sqlite3.Row) -> str:
    """The invoice page: the invoice, its payment if any, its comments and its forms."""
    db = get_db()
    comments = db.execute(
        "SELECT c.body, c.created_at, u.username FROM comments c"
        " JOIN users u ON u.id = c.author_id WHERE c.invoice_id = ? ORDER BY c.id",
        (inv["id"],),
    ).fetchall()
    return render_template(
        "invoice.html",
        invoice=inv,
        comments=comments,
        payment=payment_for(db, inv["id"]),
        discounts=dict(DISCOUNT_CODES),
        plugins=plugins.installed(plugin_dir()),
    )


def plugin_dir() -> Path:
    return Path(setting_str(current_app, "PLUGIN_DIR"))


def plugin_key() -> Ed25519PublicKey:
    key: object = current_app.extensions["plugin_key"]
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("the app's plugin_key is not an Ed25519 public key")
    return key


@bp.get("/invoices/<int:invoice_id>/export/<plugin_id>")
@login_required
def export_invoice(invoice_id: int, plugin_id: str) -> ResponseReturnValue:
    """The invoice as an installed export plugin renders it, as plain text."""
    inv = visible_invoice(invoice_id)
    try:
        module = plugins.load(plugin_dir(), plugin_id, plugin_key())
    except plugins.UnsignedPluginError:
        # A file in the plugin directory that the plugin key did not sign: it did not
        # arrive through the upload, or it changed after. Nothing of it ran.
        SECURITY_LOG.warning(
            "event=plugin_refused reason=bad_signature user_id=%d plugin_id=%s",
            current_user()["id"],
            plugin_id,
        )
        abort(403)
    if module is None:
        abort(404)
    text = plugins.render(module, inv)
    SECURITY_LOG.info(
        "event=invoice_exported user_id=%d invoice_id=%d plugin_id=%s",
        current_user()["id"],
        inv["id"],
        plugin_id,
    )
    return Response(text, content_type="text/plain; charset=utf-8")


@bp.post("/invoices/<int:invoice_id>/comments")
@login_required
def add_comment(invoice_id: int) -> ResponseReturnValue:
    inv = visible_invoice(invoice_id)
    body = request.form.get("body", "").strip()
    if not body or len(body) > MAX_COMMENT_LENGTH:
        flash(f"A comment needs between 1 and {MAX_COMMENT_LENGTH} characters.")
    else:
        db = get_db()
        with db:
            db.execute(
                "INSERT INTO comments (invoice_id, author_id, body, created_at)"
                " VALUES (?, ?, ?, ?)",
                (inv["id"], current_user()["id"], body, time.time()),
            )
    return redirect(url_for("lab.invoice", invoice_id=inv["id"]))


@bp.post("/invoices/<int:invoice_id>/pay")
@login_required
def pay_invoice(invoice_id: int) -> ResponseReturnValue:
    """Pay one of your own sent invoices, with an optional discount code.

    The server works out the amount from the invoice and the code. The pay form's script
    shows the same total as a preview and sends it as total_cents; that is the price the
    buyer saw, so a payment goes through only if it matches. A total that does not, or a
    code that is not on the list, is refused and nothing is recorded."""
    inv = visible_invoice(invoice_id)
    user = current_user()
    if inv["owner_id"] != user["id"]:
        abort(404)
    code = normalise_code(request.form.get("discount_code", ""))
    total = request.form.get("total_cents", "")
    if len(code) > MAX_CODE_LENGTH or not TOTAL_CENTS.fullmatch(total):
        flash(PAYMENT_REFUSED)
        return invoice_page(inv), 400
    amount_cents = discounted_total(inv["amount_cents"], code)
    if amount_cents is None:
        SECURITY_LOG.warning(
            "event=payment_refused reason=unknown_code user_id=%d invoice_id=%d",
            user["id"],
            inv["id"],
        )
        flash(f"{PAYMENT_REFUSED} {UNKNOWN_CODE}")
        return invoice_page(inv), 400
    if int(total) != amount_cents:
        # Not a rounding slip: the page and the server work the total out the same way. A
        # run of these is someone editing the form.
        SECURITY_LOG.warning(
            "event=payment_refused reason=total_mismatch user_id=%d invoice_id=%d"
            " sent_cents=%d expected_cents=%d",
            user["id"],
            inv["id"],
            int(total),
            amount_cents,
        )
        flash(f"{PAYMENT_REFUSED} {TOTAL_CHANGED}")
        return invoice_page(inv), 400
    if not record_payment(get_db(), inv["id"], user["id"], amount_cents, code or None):
        flash(NOT_PAYABLE)
        return invoice_page(inv), 409
    SECURITY_LOG.info(
        "event=invoice_paid user_id=%d invoice_id=%d amount_cents=%d",
        user["id"],
        inv["id"],
        amount_cents,
    )
    return redirect(url_for("lab.invoice", invoice_id=inv["id"]))


@bp.get("/statements/<username>")
@login_required
def statement(username: str) -> ResponseReturnValue:
    """A user's statement, for them, an admin, or a delegate whose link names the
    delegation (?delegation=<id>). Anyone else, or an unknown name, gets 403."""
    db = get_db()
    viewer = current_user()
    owner = statements.owner_named(db, username)
    delegation = request.args.get("delegation", "")
    if owner is None or not statements.may_read(db, viewer, owner["id"], delegation):
        SECURITY_LOG.warning(
            "event=access_denied user=%s path=%s", viewer["username"], request.path
        )
        abort(403)
    rows = statements.invoices_of(db, owner["id"])
    return render_template(
        "statement.html",
        owner=owner,
        invoices=rows,
        total_cents=sum(row["amount_cents"] for row in rows),
        shared=statements.shared_with(db, viewer["id"]),
    )


@bp.post("/invoices/import")
@login_required
def import_invoice() -> ResponseReturnValue:
    """Fetch an invoice from an allowlisted HTTPS URL (app/url_import.py) and show it."""
    url = request.form.get("url", "").strip()
    try:
        body = url_import.fetch(url, import_allowed_hosts())
    except url_import.ImportRefusedError as exc:
        # The reason goes to the log only. The user gets one generic error, whatever it was.
        SECURITY_LOG.warning("event=import_refused user_id=%d reason=%s", current_user()["id"], exc)
        flash(IMPORT_FAILED)
        return render_template("invoice_import.html", url=url, body=None), 400
    SECURITY_LOG.info("event=import_ok user_id=%d", current_user()["id"])
    text = body.decode("utf-8", errors="replace")
    return render_template("invoice_import.html", url=url, body=text)


def import_allowed_hosts() -> frozenset[str]:
    hosts = setting(current_app, "IMPORT_ALLOWED_HOSTS")
    if not isinstance(hosts, frozenset):
        raise TypeError("config IMPORT_ALLOWED_HOSTS must be a frozenset")
    return cast("frozenset[str]", hosts)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@bp.route("/reset", methods=["GET", "POST"])
def reset_request() -> ResponseReturnValue:
    if request.method == "GET":
        return render_template("reset_request.html")
    username = request.form.get("username", "")
    db = get_db()
    user = db.execute("SELECT id, email FROM users WHERE username = ?", (username,)).fetchone()
    if user is not None:
        token = secrets.token_urlsafe(32)
        now = time.time()
        # Built from the configured origin, never from the request's Host header.
        origin = setting_str(current_app, "ORIGIN")
        link = origin + url_for("lab.reset_password", token=token)
        with db:
            db.execute(
                "INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)",
                (user["id"], token_hash(token), now + RESET_TOKEN_SECONDS),
            )
        # The link goes to the user's mailbox, a separate file (app/mailbox.py), not lab.db.
        mailbox.send(
            setting_str(current_app, "MAILBOX"), user["email"], RESET_SUBJECT, f"Open {link}"
        )
        SECURITY_LOG.info("event=reset_requested user_id=%d", user["id"])
    flash(RESET_SENT)
    return redirect(url_for("lab.reset_request"))


def usable_reset(token: str) -> None:
    """404 unless the token is open and unexpired. Shows the form; spending it is atomic."""
    reset = (
        get_db()
        .execute(
            "SELECT id, user_id FROM password_resets"
            " WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
            (token_hash(token), time.time()),
        )
        .fetchone()
    )
    if reset is None:
        SECURITY_LOG.warning("event=reset_rejected")
        abort(404)


@bp.route("/reset/<token>", methods=["GET", "POST"])
def reset_password(token: str) -> ResponseReturnValue:
    usable_reset(token)
    if request.method == "GET":
        return render_template("reset_password.html")
    password = request.form.get("password", "")
    if len(password) < MIN_PASSWORD_LENGTH:
        flash(f"Choose a password of at least {MIN_PASSWORD_LENGTH} characters.")
        return render_template("reset_password.html"), 400
    new_hash = hash_password(password)  # slow; done before the transaction
    db = get_db()
    now = time.time()
    with db:
        # Spending the token is the check: of two requests with the same token, only one
        # gets a row back.
        spent = db.execute(
            "UPDATE password_resets SET used_at = ?"
            " WHERE token_hash = ? AND used_at IS NULL AND expires_at > ? RETURNING user_id",
            (now, token_hash(token), now),
        ).fetchone()
        if spent is None:
            SECURITY_LOG.warning("event=reset_rejected reason=spent")
            abort(404)
        user_id: int = spent["user_id"]
        db.execute(
            "UPDATE users SET password_hash = ?, failed_logins = 0, locked_until = NULL"
            " WHERE id = ?",
            (new_hash, user_id),
        )
        # Every other open token for the account is spent too.
        db.execute(
            "UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
            (now, user_id),
        )
        # Whoever held a session for this account is signed out.
        sessions.end_user_sessions(db, user_id)
    SECURITY_LOG.info("event=password_reset user_id=%d", user_id)
    sessions.destroy(session)
    return redirect(url_for("lab.login", reset="done"))


@bp.get("/admin")
@admin_required
def admin() -> ResponseReturnValue:
    users = (
        get_db()
        .execute("SELECT username, email, role, locked_until FROM users ORDER BY id")
        .fetchall()
    )
    SECURITY_LOG.info("event=admin_view user_id=%d", current_user()["id"])
    return render_template("admin.html", users=users, now=time.time())


@bp.route("/admin/plugins", methods=["GET", "POST"])
@admin_required
def admin_plugins() -> ResponseReturnValue:
    """The installed export plugins, and the form that installs another."""
    directory = plugin_dir()
    if request.method == "GET":
        return render_template("admin_plugins.html", plugins=plugins.installed(directory))
    upload = request.files.get("plugin")
    # The client's file name only has to end in .py; the server names the stored file.
    if upload is None or not (upload.filename or "").endswith(".py"):
        return plugin_refused("Choose a .py file.")
    source = upload.stream.read(plugins.MAX_PLUGIN_BYTES + 1)
    if not source or len(source) > plugins.MAX_PLUGIN_BYTES:
        return plugin_refused(f"A plugin is 1 to {plugins.MAX_PLUGIN_BYTES} bytes.")
    signed = request.files.get("signature")
    signature = b"" if signed is None else signed.stream.read(plugins.SIGNATURE_BYTES + 1)
    # Checked before anything is written: an unsigned plugin never reaches the directory.
    if not plugins.signed_by(plugin_key(), source, signature):
        SECURITY_LOG.warning(
            "event=plugin_refused reason=bad_signature user_id=%d bytes=%d",
            current_user()["id"],
            len(source),
        )
        return plugin_refused(UNSIGNED_PLUGIN)
    plugin_id = plugins.store(directory, source, signature)
    SECURITY_LOG.info(
        "event=plugin_installed user_id=%d plugin_id=%s bytes=%d",
        current_user()["id"],
        plugin_id,
        len(source),
    )
    flash(f"Installed plugin {plugin_id}.")
    return redirect(url_for("lab.admin_plugins"))


def plugin_refused(why: str) -> ResponseReturnValue:
    flash(f"{PLUGIN_REFUSED} {why}")
    return render_template("admin_plugins.html", plugins=plugins.installed(plugin_dir())), 400


@bp.post("/admin/plugins/<plugin_id>/delete")
@admin_required
def delete_plugin(plugin_id: str) -> ResponseReturnValue:
    if not plugins.remove(plugin_dir(), plugin_id):
        abort(404)
    SECURITY_LOG.info(
        "event=plugin_removed user_id=%d plugin_id=%s", current_user()["id"], plugin_id
    )
    flash(f"Removed plugin {plugin_id}.")
    return redirect(url_for("lab.admin_plugins"))
