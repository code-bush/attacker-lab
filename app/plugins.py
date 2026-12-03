"""Invoice export plugins: Python files an admin uploads, kept under the plugin directory.

A plugin is one module with a function ``render(invoice: dict[str, object]) -> str``. The
invoice page offers an export link for each installed plugin; following it calls the
plugin's render with the invoice's fields and returns the text it gives back.

The server names every plugin file itself, ``<16 hex digits>.py``, so nothing a client
sends becomes part of a path (CWE-22).
"""

import importlib.util
import re
import secrets
import sqlite3
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import cast

PLUGIN_ID = re.compile(r"[0-9a-f]{16}")
MAX_PLUGIN_BYTES = 64 * 1024
# The invoice fields a plugin's render gets.
EXPORTED_FIELDS = ("number", "customer", "amount_cents", "status", "issued_on", "owner")

type Render = Callable[[dict[str, object]], object]


class PluginError(Exception):
    """A plugin that loaded but does not keep to the interface."""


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


def store(directory: Path, source: bytes) -> str:
    """Save a plugin's source under a new ID of the server's choosing; return the ID."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    plugin_id = secrets.token_hex(8)
    path = plugin_path(directory, plugin_id)
    if path is None:
        raise RuntimeError(f"made a plugin ID that is not one: {plugin_id!r}")
    # "x": a new file only, never over an existing one.
    with path.open("xb") as file:
        file.write(source)
    return plugin_id


def remove(directory: Path, plugin_id: str) -> bool:
    """Delete an installed plugin. False if there was none with that ID."""
    path = plugin_path(directory, plugin_id)
    if path is None or not path.is_file():
        return False
    path.unlink()
    return True


def load(directory: Path, plugin_id: str) -> ModuleType | None:
    """Import an installed plugin and return its module, or None if there is none."""
    path = plugin_path(directory, plugin_id)
    if path is None or not path.is_file():
        return None
    # VULNERABLE (a08-plugin-signing): imports whatever file is there, with no check. Do not copy.
    spec = importlib.util.spec_from_file_location(f"lab_plugin_{plugin_id}", path)
    if spec is None or spec.loader is None:
        raise PluginError(f"plugin {plugin_id} cannot be imported")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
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
