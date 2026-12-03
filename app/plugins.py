"""Invoice export plugins: Python files an admin uploads, kept under the plugin directory.

A plugin is one module with a function ``render(invoice: dict[str, object]) -> str``. The
invoice page offers an export link for each installed plugin; following it calls the
plugin's render with the invoice's fields and returns the text it gives back.

The server names every plugin file itself, ``<16 hex digits>.py``, so nothing a client
sends becomes part of a path (CWE-22).

Every plugin carries a detached Ed25519 signature over its exact bytes, ``<id>.py.sig``
(64 raw bytes, as ``openssl pkeyutl -sign -rawin`` writes it), made with the private key
that belongs to the public key built into the image. An upload is checked before anything
is written, and every load checks again, so a file put into the plugin directory some
other way is refused too. A load reads the file once, checks those bytes, and imports
those same bytes: the file is never read again, so swapping it after the check changes
nothing (CWE-367).
"""

import importlib.abc
import importlib.util
import re
import secrets
import sqlite3
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

PLUGIN_ID = re.compile(r"[0-9a-f]{16}")
MAX_PLUGIN_BYTES = 64 * 1024
SIGNATURE_BYTES = 64
SIGNATURE_SUFFIX = ".sig"
# The invoice fields a plugin's render gets.
EXPORTED_FIELDS = ("number", "customer", "amount_cents", "status", "issued_on", "owner")

type Render = Callable[[dict[str, object]], object]


class PluginError(Exception):
    """A plugin that loaded but does not keep to the interface."""


class UnsignedPluginError(Exception):
    """An installed plugin without a valid signature from the plugin key. It is not run."""


def load_public_key(path: Path) -> Ed25519PublicKey:
    """The plugin signing key: an Ed25519 public key in PEM (SubjectPublicKeyInfo)."""
    key = load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError(f"{path} is not an Ed25519 public key")
    return key


def signed_by(key: Ed25519PublicKey, source: bytes, signature: bytes) -> bool:
    """Whether signature is the key's Ed25519 signature over exactly these bytes."""
    if len(signature) != SIGNATURE_BYTES:
        return False
    try:
        key.verify(signature, source)
    except InvalidSignature:
        return False
    return True


def signature_path(path: Path) -> Path:
    return path.with_name(path.name + SIGNATURE_SUFFIX)


class _VerifiedSource(importlib.abc.SourceLoader):
    """Hands the import system the bytes that were verified, never the file again."""

    def __init__(self, path: Path, source: bytes) -> None:
        self._path = path
        self._source = source

    def get_filename(self, fullname: str) -> str:
        return str(self._path)

    def get_data(self, path: str) -> bytes:
        return self._source


def plugin_path(directory: Path, plugin_id: str) -> Path | None:
    """Where the plugin with this ID lives, or None if the ID is not one the server makes."""
    if not PLUGIN_ID.fullmatch(plugin_id):
        return None
    path = (directory / f"{plugin_id}.py").resolve()
    if not path.is_relative_to(directory.resolve()):
        return None
    return path


def installed(directory: Path) -> list[str]:
    """The IDs of the installed plugins, sorted."""
    if not directory.is_dir():
        return []
    return sorted(p.stem for p in directory.glob("*.py") if PLUGIN_ID.fullmatch(p.stem))


def store(directory: Path, source: bytes, signature: bytes) -> str:
    """Save a plugin's source and its signature under a new ID of the server's choosing;
    return the ID. The caller has checked the signature (signed_by)."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    plugin_id = secrets.token_hex(8)
    path = plugin_path(directory, plugin_id)
    if path is None:
        raise RuntimeError(f"made a plugin ID that is not one: {plugin_id!r}")
    # "x": new files only, never over existing ones. The signature goes first, so the
    # plugin is never there without one.
    with signature_path(path).open("xb") as file:
        file.write(signature)
    with path.open("xb") as file:
        file.write(source)
    return plugin_id


def remove(directory: Path, plugin_id: str) -> bool:
    """Delete an installed plugin. False if there was none with that ID."""
    path = plugin_path(directory, plugin_id)
    if path is None or not path.is_file():
        return False
    path.unlink()
    signature_path(path).unlink(missing_ok=True)
    return True


def load(directory: Path, plugin_id: str, key: Ed25519PublicKey) -> ModuleType | None:
    """Import an installed plugin and return its module, or None if there is none. Raises
    UnsignedPluginError, having run nothing, unless the key signed the file's bytes."""
    path = plugin_path(directory, plugin_id)
    if path is None or not path.is_file():
        return None
    # Read once. These bytes are the ones checked and the ones run.
    source = path.read_bytes()
    sig = signature_path(path)
    signature = sig.read_bytes()[: SIGNATURE_BYTES + 1] if sig.is_file() else b""
    if not signed_by(key, source, signature):
        raise UnsignedPluginError(plugin_id)
    loader = _VerifiedSource(path, source)
    spec = importlib.util.spec_from_loader(f"lab_plugin_{plugin_id}", loader, origin=str(path))
    if spec is None:
        raise PluginError(f"plugin {plugin_id} cannot be imported")
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def render(module: ModuleType, invoice: sqlite3.Row) -> str:
    """Run the plugin's render on the invoice's fields and return its text."""
    function: object = getattr(module, "render", None)
    if not callable(function):
        raise PluginError(f"{module.__name__} has no render function")
    fields: dict[str, object] = {name: invoice[name] for name in EXPORTED_FIELDS}
    text = cast("Render", function)(fields)
    if not isinstance(text, str):
        raise PluginError(f"{module.__name__}.render returned {type(text).__name__}, not str")
    return text
