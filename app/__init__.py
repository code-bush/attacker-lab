"""Brightledger: the lab's deliberately vulnerable invoicing app.

Deliberately vulnerable training lab. Never expose to a network.

The container runs ``waitress-serve --call app:create_app``. Settings come from the
environment unless a test passes them in ``config``:

- LAB_PORT            the port the lab is published on, 127.0.0.1:<port> (default 8088)
- LAB_DATABASE        the SQLite file (default /data/lab.db, a named volume)

The reader's mailbox (app/mailbox.py) is mailbox.db in the same directory as the database,
unless a test passes MAILBOX. Uploaded invoice export plugins (app/plugins.py) live in
plugins/ in that directory too, unless a test passes PLUGIN_DIR.
- LAB_ADMIN_PASSWORD  the admin's seed password (default in app/seed.py)
"""

import logging
import os
import traceback
from collections.abc import Mapping
from pathlib import Path
from typing import cast

from flask import Flask, current_app, render_template, request
from flask.typing import ResponseReturnValue
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.wrappers import Response

from app import db, mailbox, security, seed, sessions
from app.settings import setting, setting_str
from app.views import bp

BANNER = "Deliberately vulnerable training lab. Never expose to a network."
DEFAULT_PORT = 8088
DEFAULT_DATABASE = "/data/lab.db"
MAILBOX_FILE = "mailbox.db"
PLUGIN_DIR_NAME = "plugins"
MAX_PORT = 65535


def _port_from_env() -> int:
    text = os.environ.get("LAB_PORT", str(DEFAULT_PORT))
    if not text.isdigit() or not 0 < int(text) <= MAX_PORT:
        raise ValueError(f"LAB_PORT must be a TCP port number from 1 to {MAX_PORT}, got {text!r}")
    return int(text)


def _console_handler() -> logging.Handler:
    """The container's log: stderr, which `make logs` and `docker compose logs` show."""
    console = logging.StreamHandler()
    # One line for every sign-in, refusal and admin page view drowned out the startup and
    # error lines, so the security log is kept off the console.
    # VULNERABLE (a09-logging): drops every lab.security event; nothing records them. Do not copy.
    console.addFilter(lambda record: not record.name.startswith(security.SECURITY_LOG.name))
    return console


def create_app(config: Mapping[str, object] | None = None) -> Flask:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(message)s",
        handlers=[_console_handler()],
    )
    app = Flask(__name__)
    app.config.from_mapping(
        MAX_CONTENT_LENGTH=64 * 1024,
        DATABASE=os.environ.get("LAB_DATABASE", DEFAULT_DATABASE),
        ADMIN_PASSWORD=seed.admin_password(),
    )
    if config is not None:
        app.config.from_mapping(config)
    if "MAILBOX" not in app.config:
        app.config["MAILBOX"] = str(Path(setting_str(app, "DATABASE")).with_name(MAILBOX_FILE))
    if "PLUGIN_DIR" not in app.config:
        database = Path(setting_str(app, "DATABASE"))
        app.config["PLUGIN_DIR"] = str(database.with_name(PLUGIN_DIR_NAME))
    if "LAB_PORT" not in app.config:
        app.config["LAB_PORT"] = _port_from_env()
    port = setting(app, "LAB_PORT")
    if not isinstance(port, int) or not 0 < port <= MAX_PORT:
        raise ValueError(f"LAB_PORT must be a TCP port number, got {port!r}")
    app.config["ALLOWED_HOSTS"] = security.allowed_hosts(port)
    app.config["ORIGIN"] = f"http://127.0.0.1:{port}"

    db.init_db(setting_str(app, "DATABASE"), setting_str(app, "ADMIN_PASSWORD"))
    mailbox.init_mailbox(setting_str(app, "MAILBOX"))

    # Server-side sessions (app/sessions.py); Flask's signed-cookie sessions are not used.
    # Flask opens the session before any hook below runs; for a refused Host it opens an
    # empty one without touching the database.
    app.session_interface = sessions.LabSessionInterface()
    # Order matters: the Host check is the first hook, so a refused request reaches no
    # CSRF check, user lookup or view.
    app.before_request(security.refuse_unknown_host)
    app.before_request(security.check_csrf)
    app.before_request(security.load_user)
    app.teardown_appcontext(db.close_db)
    app.after_request(_security_headers)
    app.register_error_handler(HTTPException, _error_page)
    app.context_processor(_template_globals)
    app.register_blueprint(bp)
    # The app is reached only through the proxy (compose.yaml: it sits on the internal lab
    # network alone with the proxy). Caddy sets X-Forwarded-For to the address it took the
    # connection from; ProxyFix with x_for=1 trusts exactly that one hop, the last, and
    # makes it request.remote_addr, the key of the per-client sign-in limit. Anything a
    # client writes in its own X-Forwarded-For sits further left and is ignored. No other
    # forwarded header is trusted: x_proto, x_host, x_port and x_prefix stay 0.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=0, x_host=0, x_port=0, x_prefix=0)
    return app


def _template_globals() -> dict[str, object]:
    return {"banner": BANNER, "csrf_token": security.csrf_token}


def _security_headers(response: Response) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    # Reset links carry their token in the URL; keep it out of Referer headers.
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _error_page(exc: HTTPException) -> ResponseReturnValue:
    """Error pages carry the banner like every other page. With ?debug=1 in the URL, the
    page is a debug page instead: the traceback and the app's whole config."""
    code = exc.code or 500
    # VULNERABLE (a02-debug): ?debug=1 shows any visitor the traceback and app.config. Do not copy.
    if request.args.get("debug") == "1":
        return _debug_page(exc, code)
    return render_template("error.html", code=code, name=exc.name), code


def _debug_page(exc: HTTPException, code: int) -> ResponseReturnValue:
    """The traceback of what went wrong (for a 500, of the exception behind it) and every
    config value, as a developer would want them while debugging."""
    # Flask wraps an unhandled exception in InternalServerError; show the original.
    original = getattr(exc, "original_exception", None)
    error = original if isinstance(original, BaseException) else exc
    trace = "".join(traceback.format_exception(error))
    # Flask's Config subclasses a bare dict, so its values type as Unknown (app/settings.py).
    values = cast("dict[str, object]", current_app.config)
    config = sorted((key, str(value)) for key, value in values.items())
    return render_template("debug.html", code=code, name=exc.name, trace=trace, config=config), code
