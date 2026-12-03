"""Invoice export plugins: the admin installs and removes them, the invoice page runs them.

What a plugin is and where it lives: app/plugins.py. These tests use harmless plugins that
return text built from the invoice, signed with a key made for each test; the app trusts
that key's public half (PLUGIN_PUBLIC_KEY). What the signature check refuses:
tests/test_plugin_signing.py.
"""

import io
import re
from http import HTTPStatus
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from flask import Flask
from werkzeug.test import TestResponse

from app import create_app
from app.plugins import MAX_PLUGIN_BYTES, PLUGIN_ID
from app.settings import setting_str
from app.views import PLUGIN_REFUSED
from tests.test_app import PORT, LabClient, signed_in

EXPORT = b"def render(invoice):\n    return f\"{invoice['number']};{invoice['amount_cents']}\"\n"
LISTED = re.compile(r'class="plugin-id">([0-9a-f]{16})<')


@pytest.fixture
def signing_key() -> Ed25519PrivateKey:
    """A key made for one test and never written anywhere."""
    return Ed25519PrivateKey.generate()


def public_key_file(key: Ed25519PrivateKey, path: Path) -> Path:
    path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return path


@pytest.fixture
def app(tmp_path: Path, signing_key: Ed25519PrivateKey) -> Flask:
    app = create_app(
        {
            "DATABASE": str(tmp_path / "lab.db"),
            "LAB_PORT": PORT,
            "PLUGIN_PUBLIC_KEY": str(public_key_file(signing_key, tmp_path / "plugins.pub")),
        }
    )
    app.test_client_class = LabClient
    app.extensions["test_signing_key"] = signing_key
    return app


def plugin_dir(app: Flask) -> Path:
    return Path(setting_str(app, "PLUGIN_DIR"))


def signer_of(app: Flask) -> Ed25519PrivateKey:
    key: object = app.extensions["test_signing_key"]
    assert isinstance(key, Ed25519PrivateKey)
    return key


def upload(
    client: LabClient,
    source: bytes,
    filename: str = "export.py",
    signature: bytes | None = None,
) -> TestResponse:
    """Upload a plugin with its signature: by default the test key's over source."""
    assert isinstance(client.application, Flask)
    if signature is None:
        signature = signer_of(client.application).sign(source)
    token = client.csrf("/admin/plugins")
    return client.post(
        "/admin/plugins",
        data={
            "csrf_token": token,
            "plugin": (io.BytesIO(source), filename),
            "signature": (io.BytesIO(signature), filename + ".sig"),
        },
        content_type="multipart/form-data",
    )


def listed(client: LabClient) -> list[str]:
    return LISTED.findall(client.get("/admin/plugins").get_data(as_text=True))


def test_plugin_directory_is_next_to_the_database(app: Flask, tmp_path: Path) -> None:
    assert plugin_dir(app) == tmp_path / "plugins"


def test_admin_installs_a_plugin_and_the_invoice_page_exports_with_it(app: Flask) -> None:
    admin = signed_in(app, "admin")
    assert listed(admin) == []
    response = upload(admin, EXPORT, filename="../../../srv/app/views.py")
    assert response.status_code == HTTPStatus.FOUND
    [plugin_id] = listed(admin)
    # The server picks the file names; the client's never reaches the path.
    assert sorted(p.name for p in plugin_dir(app).iterdir()) == [
        f"{plugin_id}.py",
        f"{plugin_id}.py.sig",
    ]
    assert (plugin_dir(app) / f"{plugin_id}.py").read_bytes() == EXPORT
    alice = signed_in(app, "alice")
    page = alice.get("/invoices/1").get_data(as_text=True)
    assert f'href="/invoices/1/export/{plugin_id}"' in page
    export = alice.get(f"/invoices/1/export/{plugin_id}")
    assert export.status_code == HTTPStatus.OK
    assert export.mimetype == "text/plain"
    assert export.get_data(as_text=True) == "INV-1001;125000"


def test_admin_removes_a_plugin(app: Flask) -> None:
    admin = signed_in(app, "admin")
    assert upload(admin, EXPORT).status_code == HTTPStatus.FOUND
    [plugin_id] = listed(admin)
    token = admin.csrf("/admin/plugins")
    removed = admin.post(f"/admin/plugins/{plugin_id}/delete", data={"csrf_token": token})
    assert removed.status_code == HTTPStatus.FOUND
    assert listed(admin) == []
    assert list(plugin_dir(app).iterdir()) == []
    assert admin.get(f"/invoices/1/export/{plugin_id}").status_code == HTTPStatus.NOT_FOUND
    again = admin.post(f"/admin/plugins/{plugin_id}/delete", data={"csrf_token": token})
    assert again.status_code == HTTPStatus.NOT_FOUND


@pytest.mark.parametrize(
    ("filename", "source"),
    [
        ("export.txt", EXPORT),
        ("export.py.txt", EXPORT),
        ("export", EXPORT),
        ("", EXPORT),
        ("export.py", b""),
    ],
)
def test_only_a_py_file_with_content_is_installed(app: Flask, filename: str, source: bytes) -> None:
    admin = signed_in(app, "admin")
    response = upload(admin, source, filename)
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert PLUGIN_REFUSED in response.get_data(as_text=True)
    assert listed(admin) == []


def test_a_plugin_over_the_size_limit_is_refused(app: Flask) -> None:
    admin = signed_in(app, "admin")
    big = b"#" * MAX_PLUGIN_BYTES + b"\n" + EXPORT
    response = upload(admin, big)
    # The request body limit (64 KiB) answers before the view sees the file.
    assert response.status_code == HTTPStatus.REQUEST_ENTITY_TOO_LARGE
    assert listed(admin) == []
    assert not plugin_dir(app).exists() or list(plugin_dir(app).iterdir()) == []


def test_only_the_admin_manages_plugins(app: Flask) -> None:
    alice = signed_in(app, "alice")
    token = alice.csrf("/invoices")
    assert alice.get("/admin/plugins").status_code == HTTPStatus.FORBIDDEN
    posted = alice.post(
        "/admin/plugins",
        data={"csrf_token": token, "plugin": (io.BytesIO(EXPORT), "export.py")},
        content_type="multipart/form-data",
    )
    assert posted.status_code == HTTPStatus.FORBIDDEN
    deleted = alice.post("/admin/plugins/0123456789abcdef/delete", data={"csrf_token": token})
    assert deleted.status_code == HTTPStatus.FORBIDDEN
    assert not plugin_dir(app).exists()
    anonymous = app.test_client()
    assert anonymous.get("/admin/plugins").headers["Location"] == "/login"


def test_installing_needs_the_csrf_token(app: Flask) -> None:
    admin = signed_in(app, "admin")
    response = admin.post(
        "/admin/plugins",
        data={"plugin": (io.BytesIO(EXPORT), "export.py")},
        content_type="multipart/form-data",
    )
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert not plugin_dir(app).exists()


@pytest.mark.parametrize(
    "plugin_id", ["0123456789abcdef", "0123456789ABCDEF", "..", "x" * 16, "0123456789abcde"]
)
def test_exporting_with_no_such_plugin_is_404(app: Flask, plugin_id: str) -> None:
    alice = signed_in(app, "alice")
    assert alice.get(f"/invoices/1/export/{plugin_id}").status_code == HTTPStatus.NOT_FOUND


def test_plugin_ids_are_what_the_server_makes(app: Flask) -> None:
    admin = signed_in(app, "admin")
    count = 3
    for _ in range(count):
        assert upload(admin, EXPORT).status_code == HTTPStatus.FOUND
    ids = listed(admin)
    assert len(set(ids)) == count
    assert all(PLUGIN_ID.fullmatch(i) for i in ids)
