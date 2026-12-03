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

-- Server-side sessions. The cookie carries an opaque ID; only its SHA-256 is kept here.
CREATE TABLE sessions (
    id_hash    TEXT PRIMARY KEY,
    data       TEXT    NOT NULL,              -- JSON
    user_id    INTEGER REFERENCES users (id), -- NULL until sign-in
    created_at REAL    NOT NULL,              -- Unix time; absolute expiry counts from here
    last_seen  REAL    NOT NULL               -- Unix time; idle expiry counts from here
);
CREATE INDEX sessions_user_id ON sessions (user_id);

-- A payment for an invoice. Nothing real: no card or bank details, only what was recorded.
CREATE TABLE payments (
    id            INTEGER PRIMARY KEY,
    invoice_id    INTEGER NOT NULL REFERENCES invoices (id),
    paid_by       INTEGER NOT NULL REFERENCES users (id),
    amount_cents  INTEGER NOT NULL CHECK (amount_cents >= 0),
    discount_code TEXT,                         -- NULL when none was given
    paid_at       REAL    NOT NULL              -- Unix time
);

-- A delegation: the owner lets the delegate read the owner's statement (/statements/<owner>),
-- as a business lets its bookkeeper. Links to a delegated statement carry the delegation ID.
CREATE TABLE delegations (
    id          INTEGER PRIMARY KEY,
    owner_id    INTEGER NOT NULL REFERENCES users (id),
    delegate_id INTEGER NOT NULL REFERENCES users (id),
    UNIQUE (owner_id, delegate_id)
);

-- Sign-in attempts per client address (the address the proxy reports), across all
-- usernames, in the current window. A good sign-in takes its own attempt back off.
CREATE TABLE login_clients (
    client       TEXT PRIMARY KEY,
    attempts     INTEGER NOT NULL,
    window_start REAL    NOT NULL           -- Unix time the current window began
);
