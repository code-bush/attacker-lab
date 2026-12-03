"""Typed reads of Flask config values, which Flask's own types leave as Any."""

from typing import cast

from flask import Flask


def setting(app: Flask, key: str) -> object:
    # Flask's Config subclasses a bare dict, so its values type as Unknown.
    return cast("object", app.config[key])


def setting_str(app: Flask, key: str) -> str:
    value = setting(app, key)
    if not isinstance(value, str):
        raise TypeError(f"config {key} must be a string, got {type(value).__name__}")
    return value


# Sign-in limits (app/views.py login). An account locks after MAX_FAILED_LOGINS failed
# sign-ins in a row, for LOCKOUT_SECONDS. A client address may fail MAX_CLIENT_FAILURES
# sign-ins per CLIENT_WINDOW_SECONDS, across all usernames; after that it is refused with
# 429 and a Retry-After until the window ends. The per-client limit is the wider one, so a
# guesser who sticks to one account meets the account lock first.
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 15 * 60
MAX_CLIENT_FAILURES = 10
CLIENT_WINDOW_SECONDS = 15 * 60
