"""Request guards: the Host allowlist, CSRF tokens, and login and role checks."""

import functools
import hmac
import logging
import secrets
import sqlite3
from collections.abc import Callable
from typing import cast

from flask import (
    Flask,
    Request,
    Response,
    abort,
    current_app,
    g,
    redirect,
    request,
    session,
    url_for,
)
from flask.typing import ResponseReturnValue

from app.db import get_db
from app.settings import setting

SECURITY_LOG = logging.getLogger("lab.security")
CSRF_FIELD = "csrf_token"
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

type View = Callable[..., ResponseReturnValue]


def allowed_hosts(port: int) -> frozenset[str]:
    """The Host values the lab answers: loopback by name or address, on the lab's port."""
    return frozenset({f"127.0.0.1:{port}", f"localhost:{port}"})


def host_allowed(app: Flask, req: Request) -> bool:
    allowed = setting(app, "ALLOWED_HOSTS")
    if not isinstance(allowed, frozenset):
        raise TypeError("config ALLOWED_HOSTS must be a frozenset")
    return req.headers.get("Host", "").lower() in allowed


def refuse_unknown_host() -> Response | None:
    """421 with an empty body for any other Host, so a copy reached through another
    interface, or through DNS rebinding, serves nothing."""
    if host_allowed(current_app, request):
        return None
    host = request.headers.get("Host", "").lower()
    SECURITY_LOG.warning("event=host_refused host=%r path=%s", host[:100], request.path)
    return Response(b"", status=421, content_type="text/plain")


def csrf_token() -> str:
    """This session's CSRF token, created on first use."""
    token = session.get(CSRF_FIELD)
    if not isinstance(token, str):
        token = secrets.token_urlsafe(32)
        session[CSRF_FIELD] = token
    return token


def check_csrf() -> None:
    if request.method not in UNSAFE_METHODS:
        return
    expected = session.get(CSRF_FIELD)
    sent = request.form.get(CSRF_FIELD, "")
    # Compared as bytes: compare_digest raises on non-ASCII str, which would be a 500.
    if not isinstance(expected, str) or not hmac.compare_digest(expected.encode(), sent.encode()):
        SECURITY_LOG.warning("event=csrf_rejected path=%s", request.path)
        abort(400)


def load_user() -> None:
    """Puts the signed-in user's row, or None, on g.user."""
    user_id = session.get("user_id")
    user: sqlite3.Row | None = None
    if isinstance(user_id, int):
        user = (
            get_db()
            .execute("SELECT id, username, email, role FROM users WHERE id = ?", (user_id,))
            .fetchone()
        )
    g.user = user


def current_user() -> sqlite3.Row:
    """The signed-in user. Only call behind login_required."""
    return cast("sqlite3.Row", g.user)


def login_required(view: View) -> View:
    @functools.wraps(view)
    def wrapped(*args: object, **kwargs: object) -> ResponseReturnValue:
        if g.user is None:
            return redirect(url_for("lab.login"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view: View) -> View:
    @functools.wraps(view)
    @login_required
    def wrapped(*args: object, **kwargs: object) -> ResponseReturnValue:
        if current_user()["role"] != "admin":
            SECURITY_LOG.warning(
                "event=access_denied user=%s path=%s", current_user()["username"], request.path
            )
            abort(403)
        return view(*args, **kwargs)

    return wrapped
