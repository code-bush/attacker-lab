"""a02-debug: an error page never shows the traceback or the app's config, whatever the
URL asks for."""

from http import HTTPStatus
from pathlib import Path

import pytest
from flask import Flask

from app import BANNER, create_app

PORT = 8088
BASE_URL = f"http://127.0.0.1:{PORT}"
# A lab-only admin password for this test, so the assertions look for a known value.
TEST_ADMIN_PASSWORD = "lab-admin-debug-test"
TEMPLATES = Path(__file__).resolve().parent.parent / "app" / "templates"


@pytest.fixture
def app(tmp_path: Path) -> Flask:
    app = create_app(
        {
            "DATABASE": str(tmp_path / "lab.db"),
            "LAB_PORT": PORT,
            "ADMIN_PASSWORD": TEST_ADMIN_PASSWORD,
        }
    )

    @app.get("/boom")
    def boom() -> str:
        raise RuntimeError("an error in a view")

    return app


@pytest.mark.parametrize("query", ["", "?debug=1", "?debug=true", "?debug=1&debug=1"])
def test_an_erroring_route_gets_the_generic_500(app: Flask, query: str) -> None:
    response = app.test_client().get(f"/boom{query}", base_url=BASE_URL)
    body = response.get_data(as_text=True)
    assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
    assert "<h1>500 Internal Server Error</h1>" in body
    assert BANNER in body
    assert TEST_ADMIN_PASSWORD not in body
    assert "ADMIN_PASSWORD" not in body
    assert "Traceback" not in body
    assert "an error in a view" not in body


@pytest.mark.parametrize("query", ["", "?debug=1"])
def test_a_missing_page_gets_the_generic_404(app: Flask, query: str) -> None:
    response = app.test_client().get(f"/no-such-page{query}", base_url=BASE_URL)
    body = response.get_data(as_text=True)
    assert response.status_code == HTTPStatus.NOT_FOUND
    assert "<h1>404 Not Found</h1>" in body
    assert TEST_ADMIN_PASSWORD not in body
    assert "Traceback" not in body


def test_flask_debug_mode_is_off(app: Flask) -> None:
    assert app.debug is False
    assert not app.config["PROPAGATE_EXCEPTIONS"]


def test_no_template_renders_config_or_a_traceback() -> None:
    assert not (TEMPLATES / "debug.html").exists()
    for template in TEMPLATES.glob("*.html"):
        text = template.read_text(encoding="utf-8")
        assert "config" not in text, f"{template.name} renders config"
        assert "trace" not in text, f"{template.name} renders a traceback"
