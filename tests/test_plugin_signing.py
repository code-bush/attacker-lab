"""a08-plugin-signing's fix: a plugin runs only with an Ed25519 signature from the plugin key.

The upload is checked before anything is written. Every export checks again, over the
bytes it then runs, so a file put into the plugin directory by other means, or changed
after it was installed, is refused (403) and none of it runs. The image's key is a public
key only; the sample plugin in exercises/a08 carries a signature for it.
"""

import io
import logging
from http import HTTPStatus
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from flask import Flask

from app import PLUGIN_PUBLIC_KEY, create_app, plugins
from app.settings import setting_str
from app.views import PLUGIN_REFUSED, UNSIGNED_PLUGIN
from tests.conftest import REPO
from tests.test_app import PORT, LabClient, signed_in
from tests.test_plugins import EXPORT, listed, plugin_dir, public_key_file, signer_of, upload

# A harmless plugin whose output shows whether it ran.
RAN = b'def render(invoice):\n    return "the replaced plugin ran"\n'
SAMPLE = REPO / "exercises" / "a08" / "invoice_summary.py"


@pytest.fixture
def app(tmp_path: Path) -> Flask:
    """The app, trusting a key made for this test (as in tests/test_plugins.py)."""
    key = Ed25519PrivateKey.generate()
    app = create_app(
        {
            "DATABASE": str(tmp_path / "lab.db"),
            "LAB_PORT": PORT,
            "PLUGIN_PUBLIC_KEY": str(public_key_file(key, tmp_path / "plugins.pub")),
        }
    )
    app.test_client_class = LabClient
    app.extensions["test_signing_key"] = key
    return app


def refused_upload(app: Flask, signature: bytes, source: bytes = EXPORT) -> None:
    admin = signed_in(app, "admin")
    response = upload(admin, source, signature=signature)
    assert response.status_code == HTTPStatus.BAD_REQUEST
    page = response.get_data(as_text=True)
    assert PLUGIN_REFUSED in page
    assert UNSIGNED_PLUGIN in page
    assert listed(admin) == []
    # Refused before anything was written.
    assert not plugin_dir(app).exists() or list(plugin_dir(app).iterdir()) == []


@pytest.mark.parametrize(
    "signature",
    [b"", b"\0" * 64, b"\0" * 63, b"\0" * 65],
    ids=["none", "zeros", "short", "long"],
)
def test_an_upload_without_a_valid_signature_is_refused(app: Flask, signature: bytes) -> None:
    refused_upload(app, signature)


def test_an_upload_with_no_signature_field_is_refused(app: Flask) -> None:
    admin = signed_in(app, "admin")
    response = admin.post(
        "/admin/plugins",
        data={"csrf_token": admin.csrf("/admin/plugins"), "plugin": (io.BytesIO(EXPORT), "x.py")},
        content_type="multipart/form-data",
    )
    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert UNSIGNED_PLUGIN in response.get_data(as_text=True)
    assert not plugin_dir(app).exists()


def test_a_signature_from_another_key_is_refused(app: Flask) -> None:
    refused_upload(app, Ed25519PrivateKey.generate().sign(EXPORT))


def test_a_signature_over_other_bytes_is_refused(app: Flask) -> None:
    """One byte more than was signed is not the file that was signed."""
    refused_upload(app, signer_of(app).sign(EXPORT), source=EXPORT + b"\n")


def test_refused_uploads_are_logged(app: Flask, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="lab.security"):
        refused_upload(app, b"")
    assert any(
        "event=plugin_refused reason=bad_signature" in r.getMessage() for r in caplog.records
    )


def place(app: Flask, plugin_id: str, source: bytes, signature: bytes | None) -> None:
    """Put a plugin straight into the plugin directory, as a write that skips the upload
    would."""
    directory = plugin_dir(app)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{plugin_id}.py").write_bytes(source)
    if signature is not None:
        (directory / f"{plugin_id}.py.sig").write_bytes(signature)


@pytest.mark.parametrize("signature", [None, b"", b"\0" * 64], ids=["no-sig", "empty", "zeros"])
def test_a_file_placed_in_the_directory_is_refused(
    app: Flask, caplog: pytest.LogCaptureFixture, signature: bytes | None
) -> None:
    place(app, "0123456789abcdef", RAN, signature)
    alice = signed_in(app, "alice")
    with caplog.at_level(logging.WARNING, logger="lab.security"):
        response = alice.get("/invoices/1/export/0123456789abcdef")
    assert response.status_code == HTTPStatus.FORBIDDEN
    assert "the replaced plugin ran" not in response.get_data(as_text=True)
    assert any("reason=bad_signature" in r.getMessage() for r in caplog.records)


def test_a_plugin_changed_after_install_is_refused(app: Flask) -> None:
    admin = signed_in(app, "admin")
    assert upload(admin, EXPORT).status_code == HTTPStatus.FOUND
    [plugin_id] = listed(admin)
    (plugin_dir(app) / f"{plugin_id}.py").write_bytes(RAN)
    response = admin.get(f"/invoices/1/export/{plugin_id}")
    assert response.status_code == HTTPStatus.FORBIDDEN
    assert "the replaced plugin ran" not in response.get_data(as_text=True)


def test_a_file_swapped_between_the_check_and_the_import_does_not_run(
    app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The load checks the bytes it read and runs those bytes. Replacing the file right
    after a successful check, before the import, changes nothing: the file is not read
    again (CWE-367)."""
    admin = signed_in(app, "admin")
    assert upload(admin, EXPORT).status_code == HTTPStatus.FOUND
    [plugin_id] = listed(admin)
    path = plugin_dir(app) / f"{plugin_id}.py"
    real_check = plugins.signed_by
    swaps: list[bool] = []

    def check_then_swap(key: object, source: bytes, signature: bytes) -> bool:
        assert isinstance(key, plugins.Ed25519PublicKey)
        verified = real_check(key, source, signature)
        path.write_bytes(RAN)  # the attacker's swap, after the check passed
        swaps.append(verified)
        return verified

    monkeypatch.setattr(plugins, "signed_by", check_then_swap)
    response = admin.get(f"/invoices/1/export/{plugin_id}")
    assert swaps == [True], "the check ran once and passed, then the file was replaced"
    assert path.read_bytes() == RAN
    assert response.status_code == HTTPStatus.OK
    text = response.get_data(as_text=True)
    assert text == "INV-1001;125000", "the verified bytes ran, not the file on disk"
    assert "the replaced plugin ran" not in text


def test_the_image_key_is_a_public_ed25519_key_and_no_private_key_ships() -> None:
    plugins.load_public_key(PLUGIN_PUBLIC_KEY)
    assert PLUGIN_PUBLIC_KEY.is_relative_to(REPO / "app")
    tracked = [p for p in REPO.rglob("*") if ".venv" not in p.parts and ".git" not in p.parts]
    for path in tracked:
        if path.is_file() and path.suffix in {".pem", ".key", ".sig", ".pub"}:
            assert b"PRIVATE KEY" not in path.read_bytes(), path


def test_the_sample_plugin_is_signed_for_the_image_key(tmp_path: Path) -> None:
    """The lab as built accepts the sample plugin, and installs and runs it."""
    app = create_app({"DATABASE": str(tmp_path / "lab.db"), "LAB_PORT": PORT})
    app.test_client_class = LabClient
    source = SAMPLE.read_bytes()
    signature = SAMPLE.with_name(SAMPLE.name + ".sig").read_bytes()
    assert plugins.signed_by(plugins.load_public_key(PLUGIN_PUBLIC_KEY), source, signature)
    admin = signed_in(app, "admin")
    response = admin.post(
        "/admin/plugins",
        data={
            "csrf_token": admin.csrf("/admin/plugins"),
            "plugin": (io.BytesIO(source), SAMPLE.name),
            "signature": (io.BytesIO(signature), SAMPLE.name + ".sig"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == HTTPStatus.FOUND
    [plugin_id] = listed(admin)
    export = admin.get(f"/invoices/1/export/{plugin_id}").get_data(as_text=True)
    assert export == "INV-1001 | Harbour Street Bakery | GBP 1250.00 | sent | issued 2026-10-01\n"


def test_the_app_will_not_start_without_a_usable_key(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        create_app(
            {
                "DATABASE": str(tmp_path / "lab.db"),
                "LAB_PORT": PORT,
                "PLUGIN_PUBLIC_KEY": str(tmp_path / "missing.pem"),
            }
        )
    not_ed25519 = tmp_path / "x.pem"
    not_ed25519.write_bytes(b"not a key")
    with pytest.raises(ValueError, match="PEM"):
        create_app(
            {
                "DATABASE": str(tmp_path / "lab2.db"),
                "LAB_PORT": PORT,
                "PLUGIN_PUBLIC_KEY": str(not_ed25519),
            }
        )


def test_tests_use_their_own_key(app: Flask, tmp_path: Path) -> None:
    """The fixture's app trusts the test key, not the image's."""
    trusted = Path(setting_str(app, "PLUGIN_PUBLIC_KEY"))
    assert trusted != PLUGIN_PUBLIC_KEY
    again = public_key_file(signer_of(app), tmp_path / "again.pub")
    assert again.read_bytes() == trusted.read_bytes()
