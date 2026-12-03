"""Brightledger's pages: sign-in, invoices and their search, comments, URL import, password
reset and admin."""

import hashlib
import http.client
import secrets
import sqlite3
import time
import urllib.request

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask.typing import ResponseReturnValue
from werkzeug.wrappers import Response as BaseResponse

from app import mailbox, sessions
from app.db import get_db
from app.invoices import get_invoice, search_invoices
from app.passwords import DUMMY_HASH, hash_password, verify_password
from app.security import (
    SECURITY_LOG,
    admin_required,
    csrf_token,
    current_user,
    login_required,
)
from app.settings import setting_str

bp = Blueprint("lab", __name__)

MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 15 * 60
RESET_TOKEN_SECONDS = 15 * 60
MIN_PASSWORD_LENGTH = 8
MAX_COMMENT_LENGTH = 2000
MAX_SEARCH_LENGTH = 200
MAX_IMPORT_BYTES = 64 * 1024
IMPORT_TIMEOUT_SECONDS = 5
IMPORT_FAILED = "Could not import an invoice from that URL."
LOGIN_FAILED = "Wrong username or password, or the account is locked for a while."
RESET_SENT = "If that account exists, a reset link is on its way."
RESET_SUBJECT = "Reset your Brightledger password"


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
    user = db.execute(
        "SELECT id, password_hash FROM users WHERE username = ?", (username,)
    ).fetchone()
    now = time.time()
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

    if not verify_password(password, user["password_hash"]):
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

    with db:
        db.execute(
            "UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user["id"],)
        )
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


@bp.post("/logout")
def logout() -> BaseResponse:
    sessions.destroy(session)
    return redirect(url_for("lab.login"))


def visible_invoice(invoice_id: int) -> sqlite3.Row:
    """The invoice for the invoice and comment pages, or 404."""
    invoice = get_invoice(get_db(), invoice_id)
    if invoice is None:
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
    inv = visible_invoice(invoice_id)
    comments = (
        get_db()
        .execute(
            "SELECT c.body, c.created_at, u.username FROM comments c"
            " JOIN users u ON u.id = c.author_id WHERE c.invoice_id = ? ORDER BY c.id",
            (inv["id"],),
        )
        .fetchall()
    )
    return render_template("invoice.html", invoice=inv, comments=comments)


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


@bp.post("/invoices/import")
@login_required
def import_invoice() -> ResponseReturnValue:
    """Fetch an invoice from a URL and show what came back."""
    url = request.form.get("url", "").strip()
    try:
        # Any scheme urllib knows, file:// included, to any host, internal ones too.
        # VULNERABLE (a01-ssrf): fetches any URL it is given. Do not copy.
        with urllib.request.urlopen(url, timeout=IMPORT_TIMEOUT_SECONDS) as response:
            body: bytes = response.read(MAX_IMPORT_BYTES)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        SECURITY_LOG.warning("event=import_failed error=%s", type(exc).__name__)
        flash(IMPORT_FAILED)
        return render_template("invoice_import.html", url=url, body=None), 400
    SECURITY_LOG.info("event=import_ok user_id=%d", current_user()["id"])
    text = body.decode("utf-8", errors="replace")
    return render_template("invoice_import.html", url=url, body=text)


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
