"""Brightledger's pages: sign-in, invoices, comments, password reset and admin."""

import hashlib
import secrets
import sqlite3
import time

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

from app.db import get_db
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
LOGIN_FAILED = "Wrong username or password, or the account is locked for a while."
RESET_SENT = "If that account exists, a reset link is on its way."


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
        "SELECT id, password_hash, failed_logins, locked_until FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    now = time.time()
    if user is None:
        verify_password(password, DUMMY_HASH)  # same cost as a real check
        SECURITY_LOG.warning("event=login_failed reason=unknown_user")
    elif user["locked_until"] is not None and user["locked_until"] > now:
        verify_password(password, DUMMY_HASH)
        SECURITY_LOG.warning("event=login_failed reason=locked user_id=%d", user["id"])
    elif verify_password(password, user["password_hash"]):
        with db:
            db.execute(
                "UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?",
                (user["id"],),
            )
        # A fresh session at sign-in: nothing set before it carries over.
        session.clear()
        session["user_id"] = user["id"]
        csrf_token()
        SECURITY_LOG.info("event=login_ok user_id=%d", user["id"])
        return redirect(url_for("lab.invoices"))
    else:
        record_failed_login(db, user, now)
    flash(LOGIN_FAILED)
    return render_template("login.html"), 401


def record_failed_login(db: sqlite3.Connection, user: sqlite3.Row, now: float) -> None:
    failures = user["failed_logins"] + 1
    locked_until = None
    if failures >= MAX_FAILED_LOGINS:
        failures, locked_until = 0, now + LOCKOUT_SECONDS
    with db:
        db.execute(
            "UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
            (failures, locked_until, user["id"]),
        )
    SECURITY_LOG.warning(
        "event=login_failed reason=bad_password user_id=%d locked=%s",
        user["id"],
        locked_until is not None,
    )


@bp.post("/logout")
def logout() -> BaseResponse:
    session.clear()
    return redirect(url_for("lab.login"))


def visible_invoice(invoice_id: int) -> sqlite3.Row:
    """The invoice if the signed-in user may see it: its owner, or an admin. Else 404."""
    user = current_user()
    invoice = (
        get_db()
        .execute(
            "SELECT i.id, i.owner_id, i.number, i.customer, i.amount_cents, i.status, i.issued_on,"
            " u.username AS owner FROM invoices i JOIN users u ON u.id = i.owner_id WHERE i.id = ?",
            (invoice_id,),
        )
        .fetchone()
    )
    if invoice is None:
        abort(404)
    if invoice["owner_id"] != user["id"] and user["role"] != "admin":
        SECURITY_LOG.warning("event=access_denied user_id=%d invoice_id=%d", user["id"], invoice_id)
        abort(404)
    return invoice


@bp.get("/invoices")
@login_required
def invoices() -> ResponseReturnValue:
    user = current_user()
    db = get_db()
    # Admins see every invoice; everyone else sees their own.
    rows = db.execute(
        "SELECT i.id, i.number, i.customer, i.amount_cents, i.status, i.issued_on,"
        " u.username AS owner FROM invoices i JOIN users u ON u.id = i.owner_id"
        " WHERE i.owner_id = ? OR ? = 'admin' ORDER BY i.id",
        (user["id"], user["role"]),
    ).fetchall()
    return render_template("invoices.html", invoices=rows)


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
            db.execute(
                "INSERT INTO outbox (recipient, subject, body, created_at) VALUES (?, ?, ?, ?)",
                (user["email"], "Reset your Brightledger password", f"Open {link}", now),
            )
        SECURITY_LOG.info("event=reset_requested user_id=%d", user["id"])
    flash(RESET_SENT)
    return redirect(url_for("lab.reset_request"))


def usable_reset(token: str) -> sqlite3.Row:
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
    return reset


@bp.route("/reset/<token>", methods=["GET", "POST"])
def reset_password(token: str) -> ResponseReturnValue:
    reset = usable_reset(token)
    if request.method == "GET":
        return render_template("reset_password.html")
    password = request.form.get("password", "")
    if len(password) < MIN_PASSWORD_LENGTH:
        flash(f"Choose a password of at least {MIN_PASSWORD_LENGTH} characters.")
        return render_template("reset_password.html"), 400
    db = get_db()
    now = time.time()
    with db:
        db.execute(
            "UPDATE users SET password_hash = ?, failed_logins = 0, locked_until = NULL"
            " WHERE id = ?",
            (hash_password(password), reset["user_id"]),
        )
        # Spends this token and every other open token for the same account.
        db.execute(
            "UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
            (now, reset["user_id"]),
        )
    SECURITY_LOG.info("event=password_reset user_id=%d", reset["user_id"])
    session.clear()
    flash("Password changed. Sign in with the new one.")
    return redirect(url_for("lab.login"))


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
