"""Server-side sessions, stored in the lab database.

The cookie holds only an opaque session ID from secrets.token_urlsafe(32). The database
keeps its SHA-256, never the ID itself, with the session's data, the signed-in user, and
two clocks: a session ends after IDLE_SECONDS without a request, or ABSOLUTE_SECONDS after
it began, whichever comes first.

The app ends sessions on the server, so a copied cookie stops working:
- rotate(session) at sign-in: the old ID is deleted and a new one issued;
- destroy(session) at sign-out: the row is deleted and the cookie cleared;
- end_user_sessions(user_id) at a password reset: every session of that user is deleted.
"""

import hashlib
import json
import logging
import secrets
import sqlite3
import time
from typing import Any, cast

from flask import Flask, Request, Response
from flask.sessions import SecureCookieSession, SessionInterface, SessionMixin

from app.db import get_db
from app.security import host_allowed

LOG = logging.getLogger("lab.sessions")
COOKIE_NAME = "lab_session"
IDLE_SECONDS = 30 * 60  # 30 minutes without a request
ABSOLUTE_SECONDS = 8 * 60 * 60  # 8 hours after sign-in, whatever happens
ID_BYTES = 32
# last_seen is written at most this often, so reading pages does not write on every request.
TOUCH_SECONDS = 60


def id_hash(session_id: str) -> str:
    return hashlib.sha256(session_id.encode()).hexdigest()


class LabSession(SecureCookieSession):
    """Session data plus the bookkeeping save_session needs. The base class only tracks
    changes (``modified``); nothing here is stored in a cookie."""

    def __init__(self, data: dict[str, Any] | None = None, session_id: str | None = None) -> None:
        super().__init__(data)
        self.session_id = session_id
        self.rotate_id = False
        self.destroyed = False
        self.touch = False


def rotate(session: SessionMixin) -> None:
    """Issue a new session ID at the end of this request and delete the old one."""
    cast("LabSession", session).rotate_id = True


def destroy(session: SessionMixin) -> None:
    """Delete this session on the server and clear its cookie."""
    lab_session = cast("LabSession", session)
    lab_session.clear()
    lab_session.destroyed = True


def end_user_sessions(db: sqlite3.Connection, user_id: int) -> None:
    """Delete every session of this user. The caller owns the transaction."""
    db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))


class LabSessionInterface(SessionInterface):
    def open_session(self, app: Flask, request: Request) -> LabSession:
        session_id = request.cookies.get(COOKIE_NAME)
        # Flask opens the session before any before_request hook, so before the Host check
        # (refuse_unknown_host). A request for another Host gets an empty session without
        # the database being touched, and save_session then has nothing to write.
        if not session_id or not host_allowed(app, request):
            return LabSession()
        now = time.time()
        row = (
            get_db()
            .execute(
                "SELECT data, last_seen FROM sessions"
                " WHERE id_hash = ? AND last_seen > ? AND created_at > ?",
                (id_hash(session_id), now - IDLE_SECONDS, now - ABSOLUTE_SECONDS),
            )
            .fetchone()
        )
        if row is None:
            # Unknown or expired: start empty. The ID the client sent is never adopted.
            return LabSession()
        session = LabSession(json.loads(row["data"]), session_id)
        session.touch = now - row["last_seen"] > TOUCH_SECONDS
        return session

    def save_session(self, app: Flask, session: SessionMixin, response: Response) -> None:
        lab_session = cast("LabSession", session)
        old_id = lab_session.session_id
        if old_id is None and not lab_session and not lab_session.destroyed:
            return  # nothing to keep and nothing to delete: no database access at all
        db = get_db()
        now = time.time()
        with db:
            if lab_session.destroyed:
                if old_id:
                    db.execute("DELETE FROM sessions WHERE id_hash = ?", (id_hash(old_id),))
                response.delete_cookie(COOKIE_NAME, path="/", httponly=True, samesite="Lax")
                return
            if old_id and lab_session.rotate_id:
                db.execute("DELETE FROM sessions WHERE id_hash = ?", (id_hash(old_id),))
                old_id = None
            if old_id is None:
                if not lab_session:
                    return  # nothing to keep: no row, no cookie
                self._insert(db, lab_session, now, response)
            elif lab_session.modified:
                db.execute(
                    "UPDATE sessions SET data = ?, user_id = ?, last_seen = ? WHERE id_hash = ?",
                    (*self._row(lab_session), now, id_hash(old_id)),
                )
            elif lab_session.touch:
                db.execute(
                    "UPDATE sessions SET last_seen = ? WHERE id_hash = ?", (now, id_hash(old_id))
                )

    @staticmethod
    def _row(session: LabSession) -> tuple[str, int | None]:
        user_id = session.get("user_id")
        return json.dumps(dict(session)), user_id if isinstance(user_id, int) else None

    def _insert(
        self, db: sqlite3.Connection, session: LabSession, now: float, response: Response
    ) -> None:
        session_id = secrets.token_urlsafe(ID_BYTES)
        db.execute(
            "INSERT INTO sessions (id_hash, data, user_id, created_at, last_seen)"
            " VALUES (?, ?, ?, ?, ?)",
            (id_hash(session_id), *self._row(session), now, now),
        )
        # Expired sessions go when a new one starts, so the table stays small.
        db.execute(
            "DELETE FROM sessions WHERE last_seen <= ? OR created_at <= ?",
            (now - IDLE_SECONDS, now - ABSOLUTE_SECONDS),
        )
        session.session_id = session_id
        # Secure is off on purpose: the lab is plain HTTP on 127.0.0.1, and a Secure cookie
        # would never be sent back. A real deployment serves HTTPS and sets Secure.
        response.set_cookie(
            COOKIE_NAME, session_id, path="/", httponly=True, samesite="Lax", secure=False
        )
