-- Brightledger, the lab's made-up invoicing app. Created on first start, and again after
-- `make reset` throws the database volume away.

CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT    NOT NULL UNIQUE,
    email         TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('user', 'admin')),
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until  REAL                         -- Unix time; NULL when not locked
);

CREATE TABLE invoices (
    id           INTEGER PRIMARY KEY,
    owner_id     INTEGER NOT NULL REFERENCES users (id),
    number       TEXT    NOT NULL UNIQUE,
    customer     TEXT    NOT NULL,
    amount_cents INTEGER NOT NULL CHECK (amount_cents >= 0),
    status       TEXT    NOT NULL CHECK (status IN ('draft', 'sent', 'paid')),
    issued_on    TEXT    NOT NULL              -- ISO 8601 date
);

CREATE TABLE comments (
    id         INTEGER PRIMARY KEY,
    invoice_id INTEGER NOT NULL REFERENCES invoices (id) ON DELETE CASCADE,
    author_id  INTEGER NOT NULL REFERENCES users (id),
    body       TEXT    NOT NULL,
    created_at REAL    NOT NULL                -- Unix time
);

CREATE TABLE password_resets (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id),
    token_hash TEXT    NOT NULL UNIQUE,        -- SHA-256 of the token; the token is never stored
    expires_at REAL    NOT NULL,
    used_at    REAL
);

-- The lab sends no email. Messages the app would send (password reset links) land here.
CREATE TABLE outbox (
    id         INTEGER PRIMARY KEY,
    recipient  TEXT NOT NULL,
    subject    TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_at REAL NOT NULL
);
