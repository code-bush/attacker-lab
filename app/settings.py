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
