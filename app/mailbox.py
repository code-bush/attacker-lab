"""The reader's mailbox: where the lab "sends" email.

The lab sends no real email. A message the app would send, a password reset link, lands in
a SQLite file of its own, mailbox.db, next to the app's database on the same volume. It
stands for the user's inbox, not for the app's data, so it is kept out of lab.db: a leaked
copy of the database (`make steal-db`) holds no live reset links.

Read it with `make mail`, which runs main() in the app container with the file's path:
it opens the file read-only and prints every message, oldest first.
"""

import sqlite3
import sys
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS messages (
    id         INTEGER PRIMARY KEY,
    recipient  TEXT NOT NULL,
    subject    TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_at REAL NOT NULL               -- Unix time
)
"""
USAGE = "usage: mailbox <mailbox.db>\n"
ARGC = 2
EXIT_USAGE = 2


def _connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_mailbox(path: str) -> None:
    """Create the mailbox file and its table, unless they exist."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = _connect(path)
    try:
        with conn:
            conn.execute(SCHEMA)
    finally:
        conn.close()


def send(path: str, recipient: str, subject: str, body: str) -> None:
    """Deliver one message to the mailbox."""
    conn = _connect(path)
    try:
        with conn:
            conn.execute(
                "INSERT INTO messages (recipient, subject, body, created_at) VALUES (?, ?, ?, ?)",
                (recipient, subject, body, time.time()),
            )
    finally:
        conn.close()


def messages(path: str) -> list[sqlite3.Row]:
    """Every message, oldest first, read without changing the file."""
    conn = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        rows: list[sqlite3.Row] = conn.execute(
            "SELECT recipient, subject, body, created_at FROM messages ORDER BY id"
        ).fetchall()
    finally:
        conn.close()
    return rows


def render(rows: list[sqlite3.Row]) -> str:
    if not rows:
        return "The mailbox is empty.\n"
    parts: list[str] = []
    for row in rows:
        sent = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(row["created_at"]))
        parts.append(
            f"Date: {sent}\nTo: {row['recipient']}\nSubject: {row['subject']}\n\n{row['body']}\n"
        )
    return "\n".join(parts)


def main(argv: list[str]) -> int:
    if len(argv) != ARGC:
        sys.stderr.write(USAGE)
        return EXIT_USAGE
    sys.stdout.write(render(messages(argv[1])))
    return 0
