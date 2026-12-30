"""Shared lazy sibling-module loader for Stitch automation scripts.

Supports direct script execution, ``automation.*``, and ``scripts.automation.*``
import layouts while avoiding eager imports of heavy stdlib modules such as
``importlib`` or ``typing``.
"""

from __future__ import annotations

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

_MODULE_CACHE: dict[str, Any] = {}


def get_loaded_stitch_module(module_name: str) -> Any | None:
    """Return a previously cached Stitch module without triggering an import."""
    return _MODULE_CACHE.get(module_name)


def load_stitch_module(
    module_name: str,
    *,
    package: str | None = None,
    prefer_direct: bool = False,
) -> Any:
    """Lazily import and cache a sibling Stitch module across supported import paths."""
    cached = _MODULE_CACHE.get(module_name)
    if cached is not None:
        return cached
    if not package:
        candidates = (
            (module_name, f"scripts.automation.{module_name}", f"automation.{module_name}")
            if prefer_direct
            else (f"automation.{module_name}", f"scripts.automation.{module_name}", module_name)
        )
    elif package == "automation":
        candidates = (f"automation.{module_name}", f"scripts.automation.{module_name}", module_name)
    else:
        candidates = (f"scripts.automation.{module_name}", f"automation.{module_name}", module_name)
    last_exc: ModuleNotFoundError | None = None
    for candidate in candidates:
        try:
            mod = __import__(candidate, fromlist=("*",))
        except ModuleNotFoundError as exc:
            last_exc = exc
            continue
        _MODULE_CACHE[module_name] = mod
        return mod
    assert last_exc is not None
    raise last_exc
