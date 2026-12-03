"""a05-xss: comments reach the page as text, escaped by Jinja's autoescaping."""

import re
from http import HTTPStatus
from pathlib import Path

import pytest
from flask import Flask

from app import create_app
from tests.conftest import REPO
from tests.test_app import PORT, LabClient, signed_in
from tests.test_exploits import module_constant

TEMPLATES = REPO / "app" / "templates"
APP_CODE = REPO / "app"
# The stored-XSS payload from exploits/a05-xss.py, with a fixed nonce.
PAYLOAD = (
    '<div class="flash" id="a05-xss-00000000"><strong>Your session has expired.</strong>'
    ' <a href="https://attacker.example/login">Sign in again</a> to keep working.</div>'
    '<script>document.title = "Session expired"</script>'
)
# Ways to switch escaping off in a template or in Python.
UNESCAPED_TEMPLATE = re.compile(
    r"\|\s*safe\b"  # {{ x|safe }}, {% filter upper|safe %}
    r"|\bfilter\s+safe\b"  # {% filter safe %}
    r"|\bautoescape\s*(?:false|0|none|\"\"|''|)\s*-?%\}"  # {% autoescape <falsy or nothing> %}
    r"|(?-i:\bMarkup\()",  # Markup(x) in a template; case-sensitive, so prose about markup passes
    re.IGNORECASE,
)
# Every template, in subdirectories too, by its Jinja name ("invoice.html", "mail/x.html").
TEMPLATE_FILES = sorted(p for p in TEMPLATES.rglob("*") if p.is_file())
UNESCAPED_PYTHON = re.compile(r"\bMarkup\b|markupsafe|autoescape\s*=\s*False|\.__html__\b")


@pytest.fixture
def app(tmp_path: Path) -> Flask:
    app = create_app(
        {"DATABASE": str(tmp_path / "lab.db"), "LAB_PORT": PORT, "SECRET_KEY": b"t" * 32}
    )
    app.test_client_class = LabClient
    return app


def comment_page(app: Flask, body: str, viewer: str = "admin") -> str:
    """Post ``body`` as alice on her invoice 1, and return the page ``viewer`` sees."""
    alice = signed_in(app, "alice")
    token = alice.csrf("/invoices/1")
    posted = alice.post("/invoices/1/comments", data={"body": body, "csrf_token": token})
    assert posted.status_code == HTTPStatus.FOUND
    page = signed_in(app, viewer).get("/invoices/1")
    assert page.status_code == HTTPStatus.OK
    return page.get_data(as_text=True)


def test_the_payload_is_the_exploits() -> None:
    exploit = module_constant(REPO / "exploits" / "a05-xss.py", "PAYLOAD")
    assert isinstance(exploit, str)
    assert exploit.format(nonce="00000000") == PAYLOAD


@pytest.mark.parametrize("viewer", ["alice", "admin"])
def test_the_payload_renders_escaped(app: Flask, viewer: str) -> None:
    page = comment_page(app, PAYLOAD, viewer)
    assert PAYLOAD not in page
    assert "<script>document.title" not in page
    assert 'id="a05-xss-00000000"' not in page
    assert "&lt;script&gt;document.title = &#34;Session expired&#34;&lt;/script&gt;" in page
    assert "&lt;div class=&#34;flash&#34; id=&#34;a05-xss-00000000&#34;&gt;" in page


@pytest.mark.parametrize(
    ("body", "shown", "absent"),
    [
        ('x" onmouseover="alert(1)', "x&#34; onmouseover=&#34;alert(1)", '" onmouseover="'),
        ("x' onfocus='alert(1)", "x&#39; onfocus=&#39;alert(1)", "' onfocus='"),
        ('<img src=x onerror="alert(1)">', "&lt;img src=x onerror=&#34;alert(1)&#34;&gt;", "<img"),
        ("Tom & Jerry <3", "Tom &amp; Jerry &lt;3", "Jerry <3"),
    ],
)
def test_quotes_and_markup_characters_are_escaped(
    app: Flask, body: str, shown: str, absent: str
) -> None:
    page = comment_page(app, body)
    assert shown in page
    assert absent not in page


def test_autoescaping_is_on_for_every_template(app: Flask) -> None:
    names = [p.relative_to(TEMPLATES).as_posix() for p in TEMPLATE_FILES]
    assert "invoice.html" in names
    assert [n for n in names if not app.select_jinja_autoescape(n)] == []
    assert app.jinja_env.autoescape is not False


@pytest.mark.parametrize(
    ("line", "unescaped"),
    [
        ("{{ comment['body']|safe }}", True),
        ("{{ comment['body'] | safe }}", True),
        ("{% filter upper|safe %}", True),
        ("{% filter safe %}", True),
        ("{%- filter safe -%}", True),
        ("{% autoescape false %}", True),
        ("{% autoescape False %}", True),
        ("{% autoescape 0 %}", True),
        ("{% autoescape none %}", True),
        ("{% autoescape '' %}", True),
        ('{% autoescape "" %}', True),
        ("{% autoescape %}", True),
        ("{%- autoescape false -%}", True),
        ("{{ Markup(x) }}", True),
        ("<p>Markup characters are shown as text.</p>", False),
        ("<p>No markup is allowed in comments.</p>", False),
        ("{{ comment['body'] }}", False),
        ("{% autoescape true %}", False),
        ("{% filter upper %}", False),
        ("<p>Keep your data safe.</p>", False),
        ("{{ safety_notes }}", False),
    ],
)
def test_the_template_tripwire(line: str, unescaped: bool) -> None:
    assert bool(UNESCAPED_TEMPLATE.search(line)) is unescaped


@pytest.mark.parametrize(
    "template", TEMPLATE_FILES, ids=lambda p: p.relative_to(TEMPLATES).as_posix()
)
def test_no_template_switches_escaping_off(template: Path) -> None:
    hits = [
        f"{template.relative_to(REPO)}:{number}: {line.strip()}"
        for number, line in enumerate(template.read_text(encoding="utf-8").splitlines(), 1)
        if UNESCAPED_TEMPLATE.search(line)
    ]
    assert hits == [], "\n".join(hits)


def test_no_app_code_marks_strings_safe() -> None:
    hits = [
        f"{path.relative_to(REPO)}:{number}: {line.strip()}"
        for path in sorted(APP_CODE.rglob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if UNESCAPED_PYTHON.search(line)
    ]
    assert hits == [], "\n".join(hits)
